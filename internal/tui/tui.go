//go:build ui

// Package tui is wglink's terminal dashboard: the live state of every
// network, with plan and apply a key away, and forms to add nodes and
// connect them.
//
// It is built only with the ui build tag, as the wglink-ui build is
// (go build -tags ui ./cmd/wglink). The default wglink leaves the dashboard
// and the modules only it needs out of the binary, and its "wglink ui"
// says where to get the other build.
package tui

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/edit"
	"github.com/gureetk/wglink/internal/engine"
	"github.com/gureetk/wglink/internal/sanitize"
)

// Backend is what the dashboard drives: the engine, or a fake in tests.
type Backend interface {
	Status(ctx context.Context) (*engine.Report, error)
	Plan(ctx context.Context, network string) (*Planned, error)
	// Inventory is wglink.yaml as it stands; AddNode and Connect change it
	// as "wglink node add" and "wglink connect" do.
	Inventory() (*config.Inventory, error)
	AddNode(name string, n edit.Node) error
	Connect(c edit.Connection) (string, error)
}

// Planned is a plan and the way to apply it.
type Planned struct {
	*engine.Plan
	Apply func(ctx context.Context, logf engine.Logf) error
}

// Engine is the Backend for the inventory in dir. Each call reads the
// inventory and state again, so edits made meanwhile are picked up. A
// plan's Apply takes the inventory's lock when it is called, not while the
// plan is on screen, and stops if the inventory or the state file changed
// since the plan was made. AddNode and Connect hold the lock from before
// they read wglink.yaml until they have written it.
func Engine(dir string) Backend { return engineBackend{dir: dir, statusTimeout: engine.StatusTimeout} }

type engineBackend struct {
	dir string
	// statusTimeout bounds each node's answer to a status check, as in
	// "wglink status"; a dead node would otherwise hold up each check for
	// the two minutes a plan or an apply may wait.
	statusTimeout time.Duration
}

func (be engineBackend) Status(ctx context.Context) (*engine.Report, error) {
	s, err := engine.Open(be.dir)
	if err != nil {
		return nil, err
	}
	s.Timeout = be.statusTimeout
	return s.Status(ctx, engine.StatusOptions{})
}

func (be engineBackend) Plan(ctx context.Context, network string) (*Planned, error) {
	s, err := engine.Open(be.dir)
	if err != nil {
		return nil, err
	}
	p, err := s.Plan(ctx, engine.Options{Networks: []string{network}})
	if err != nil {
		return nil, err
	}
	return &Planned{Plan: p, Apply: func(ctx context.Context, logf engine.Logf) error { return s.Apply(ctx, p, logf) }}, nil
}

func (be engineBackend) Inventory() (*config.Inventory, error) {
	_, _, inv, err := edit.Load(be.dir)
	return inv, err
}

func (be engineBackend) AddNode(name string, n edit.Node) error {
	return edit.Change(be.dir, func(doc *config.Doc, inv *config.Inventory) error {
		return edit.AddNode(doc, inv, name, n)
	})
}

func (be engineBackend) Connect(c edit.Connection) (name string, err error) {
	err = edit.Change(be.dir, func(doc *config.Doc, inv *config.Inventory) error {
		name, err = edit.Connect(doc, inv, c)
		return err
	})
	return name, err
}

type screen int

const (
	dashboard  screen = iota
	planning          // waiting for a plan
	reviewing         // a plan on screen
	confirming        // asked whether to apply it
	applying
	done       // what apply did, or why planning failed
	addingNode // the form for a new node
	connecting // the form to join nodes in a network
)

// Model is the dashboard's state.
type Model struct {
	ctx   context.Context
	be    Backend
	title string
	every time.Duration
	style engine.Style

	width, height int
	screen        screen
	report        *engine.Report
	err           error     // from the last status check
	at            time.Time // when the report came in
	checking      bool
	tick          int // only the latest refresh timer counts
	sel           int // the selected network

	network string // the one being planned or applied
	plan    *Planned
	failed  bool
	// cancel ends the apply that is running; stopping says ctrl+c did.
	cancel   context.CancelFunc
	stopping bool
	form     *form
	note     string // a line for the dashboard, until the next key
	vp       viewport.Model
	spin     spinner.Model
}

type (
	statusMsg struct {
		r   *engine.Report
		err error
		at  time.Time
	}
	tickMsg struct{ id int }
	planMsg struct {
		p   *Planned
		err error
	}
	applyMsg struct {
		log []string
		err error
	}
)

// New makes a dashboard for the inventory named title, checking it every
// so often.
func New(ctx context.Context, be Backend, title string, every time.Duration, color bool) Model {
	return Model{
		ctx: ctx, be: be, title: title, every: every, style: engine.Style{Color: color},
		width: 80, height: 24, checking: true,
		vp:   viewport.New(viewport.WithWidth(80), viewport.WithHeight(20)),
		spin: spinner.New(spinner.WithSpinner(spinner.MiniDot)),
	}
}

// Init starts the first check.
func (m Model) Init() tea.Cmd { return tea.Batch(m.spin.Tick, m.check()) }

func (m Model) check() tea.Cmd {
	return func() tea.Msg {
		r, err := m.be.Status(m.ctx)
		return statusMsg{r, err, time.Now()}
	}
}

// back returns to the dashboard and checks again.
func (m Model) back() (Model, tea.Cmd) {
	m.screen, m.plan = dashboard, nil
	if m.checking {
		return m, nil
	}
	m.checking = true
	return m, m.check()
}

// Update handles keys, window sizes and finished work.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.vp.SetWidth(msg.Width)
		m.vp.SetHeight(max(1, msg.Height-4))
		return m, nil
	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	case statusMsg:
		m.checking, m.err = false, msg.err
		if msg.r != nil {
			m.report, m.at = msg.r, msg.at
			m.sel = min(m.sel, max(0, len(m.report.Networks)-1))
		}
		m.tick++
		id := m.tick
		return m, tea.Tick(m.every, func(time.Time) tea.Msg { return tickMsg{id} })
	case tickMsg:
		// Off the dashboard, the next check waits for the way back.
		if msg.id != m.tick || m.checking || m.screen != dashboard {
			return m, nil
		}
		m.checking = true
		return m, m.check()
	case planMsg:
		if msg.err != nil {
			return m.finish([]string{"Couldn't plan " + m.network + ": " + msg.err.Error()}, true), nil
		}
		m.screen, m.plan = reviewing, msg.p
		var b bytes.Buffer
		engine.WritePlan(&b, msg.p.Plan, m.style)
		m.vp.SetContent(b.String())
		m.vp.GotoTop()
		return m, nil
	case applyMsg:
		log := msg.log
		switch {
		case msg.err != nil && m.stopping:
			log = append(log, "", "Apply stopped by ctrl+c: "+msg.err.Error(),
				"What it did is recorded; plan again to see what is left, and apply picks up from there.")
		case msg.err != nil:
			log = append(log, "", "Apply failed: "+msg.err.Error())
		default:
			log = append(log, "", "Done.")
		}
		m.cancel, m.stopping = nil, false
		return m.finish(log, msg.err != nil), nil
	case formMsg:
		// n and c ask for a form from the dashboard. If the user has gone
		// on before the inventory is read, to a plan or into a form the
		// other key (or the same one) opened, the reply is late: it opens
		// nothing, and a failure has nothing to say it on.
		if m.screen != dashboard {
			return m, nil
		}
		if msg.err != nil {
			m.note = "Couldn't read the inventory: " + sanitize.Text(msg.err.Error())
			return m, nil
		}
		m.screen = msg.screen
		if m.screen == addingNode {
			m.form = nodeForm(msg.inv)
		} else {
			m.form = connectForm(msg.inv)
		}
		return m, m.form.start()
	case addedMsg:
		if msg.form != m.form || m.form == nil {
			return m.late("Added node "+msg.name+".", msg.err), nil
		}
		if msg.err != nil {
			m.form.err = sanitize.Text(msg.err.Error())
			return m, nil
		}
		m.screen, m.form = dashboard, nil
		m.note = "Added node " + msg.name + ". Press c to connect it to others."
		return m, nil
	case connectedMsg:
		if msg.form != m.form || m.form == nil {
			return m.late("Connected the nodes in "+msg.name+".", msg.err), nil
		}
		if msg.err != nil {
			m.form.err = sanitize.Text(msg.err.Error())
			return m, nil
		}
		m.form = nil
		return m.planNetwork(msg.name)
	case tea.KeyPressMsg:
		if m.screen == addingNode || m.screen == connecting {
			return m.formKey(msg)
		}
		return m.key(msg)
	}
	if m.form != nil {
		return m, m.form.other(msg)
	}
	if m.screen == reviewing || m.screen == done {
		var cmd tea.Cmd
		m.vp, cmd = m.vp.Update(msg)
		return m, cmd
	}
	return m, nil
}

// late handles what saving a form came to when that form is no longer the
// one open: Esc closed it while the save ran, and the user may have gone on
// to another form, a plan or an apply. An error has no form to show it on,
// and the user gave up on the form, so it is dropped. A change that did go
// through is said on the dashboard, if that is where the user is, and never
// moves them off the screen they are on.
func (m Model) late(saved string, err error) Model {
	if err == nil && m.screen == dashboard {
		m.note = saved
	}
	return m
}

// finish shows lines of output until a key is pressed. They hold errors
// and names from nodes, so they are shown through sanitize.Text.
func (m Model) finish(lines []string, failed bool) Model {
	m.screen, m.failed = done, failed
	m.vp.SetContent(sanitize.Text(strings.Join(lines, "\n")))
	m.vp.GotoTop()
	return m
}

func (m Model) key(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	k := msg.String()
	switch m.screen {
	case applying:
		// Ctrl-C stops the apply as it does "wglink apply": its context ends,
		// and what the nodes were doing is cut off. That is safe by the
		// design of apply: what is done is recorded, an SSH node with
		// systemd undoes a change it can't confirm (its revert timer), and
		// running apply again goes on from there. Other nodes have no timer:
		// a stop in the middle of a restart leaves that interface down until
		// the next apply, as with "wglink apply".
		// The dashboard waits for apply to return, which it does within
		// seconds; a second ctrl+c leaves at once, as SIGTERM would.
		if k != "ctrl+c" {
			return m, nil
		}
		if m.stopping || m.cancel == nil {
			return m, tea.Quit
		}
		m.stopping = true
		m.cancel()
		return m, nil
	case planning:
		if k == "ctrl+c" {
			return m, tea.Quit
		}
		return m, nil
	case dashboard:
		n := 0
		if m.report != nil {
			n = len(m.report.Networks)
		}
		m.note = ""
		switch k {
		case "q", "ctrl+c", "esc":
			return m, tea.Quit
		case "up", "k":
			m.sel = max(0, m.sel-1)
		case "down", "j":
			m.sel = min(max(0, n-1), m.sel+1)
		case "r":
			if !m.checking {
				m.checking = true
				return m, m.check()
			}
		case "p", "enter":
			if n > 0 {
				return m.planNetwork(m.report.Networks[m.sel].Name)
			}
		case "n":
			return m, m.openForm(addingNode)
		case "c":
			return m, m.openForm(connecting)
		}
		return m, nil
	case reviewing:
		switch k {
		case "ctrl+c":
			return m, tea.Quit
		case "q", "esc":
			return m.back()
		case "a":
			if m.canApply() {
				m.screen = confirming
			}
			return m, nil
		}
		var cmd tea.Cmd
		m.vp, cmd = m.vp.Update(msg)
		return m, cmd
	case confirming:
		switch k {
		case "y":
			m.screen = applying
			ctx, cancel := context.WithCancel(m.ctx)
			m.cancel, m.stopping = cancel, false
			p := m.plan
			return m, func() tea.Msg {
				defer cancel()
				var log []string
				err := p.Apply(ctx, func(format string, args ...any) { log = append(log, fmt.Sprintf(format, args...)) })
				return applyMsg{log, err}
			}
		case "n", "esc", "q":
			m.screen = reviewing
		case "ctrl+c":
			return m, tea.Quit
		}
		return m, nil
	case done:
		if k == "ctrl+c" {
			return m, tea.Quit
		}
		switch k {
		case "up", "down", "k", "j", "pgup", "pgdown":
			var cmd tea.Cmd
			m.vp, cmd = m.vp.Update(msg)
			return m, cmd
		}
		return m.back()
	}
	return m, nil
}

// planNetwork plans one network and shows the plan.
func (m Model) planNetwork(name string) (Model, tea.Cmd) {
	m.screen, m.network = planning, name
	be, ctx := m.be, m.ctx
	return m, func() tea.Msg {
		p, err := be.Plan(ctx, name)
		return planMsg{p, err}
	}
}

func (m Model) canApply() bool {
	return m.plan != nil && len(m.plan.Problems) == 0 && !m.plan.Empty()
}

var (
	bold   = lipgloss.NewStyle().Bold(true)
	faint  = lipgloss.NewStyle().Faint(true)
	green  = lipgloss.NewStyle().Foreground(lipgloss.Color("2"))
	yellow = lipgloss.NewStyle().Foreground(lipgloss.Color("3"))
	red    = lipgloss.NewStyle().Foreground(lipgloss.Color("1"))
	picked = lipgloss.NewStyle().Bold(true).Reverse(true)
)

// View draws the screen.
func (m Model) View() tea.View {
	var body, help string
	switch m.screen {
	case dashboard:
		body, help = m.dashboard(), "↑/↓ network · p plan · c connect nodes · n new node · r check now · q quit"
		if m.note != "" {
			help = m.note + "\n" + faint.Render(help)
		}
	case planning:
		body, help = m.spin.View()+" Planning "+sanitize.Line(m.network)+"…", "ctrl+c quit"
	case reviewing:
		body, help = m.vp.View(), "↑/↓ scroll · esc back"
		switch {
		case len(m.plan.Problems) > 0:
			help = "Fix the problems first. " + help
		case m.plan.Empty():
			help = "Nothing to change. " + help
		default:
			help = "a apply · " + help
		}
	case confirming:
		body, help = m.vp.View(), bold.Render("Apply these changes to "+sanitize.Line(m.network)+"? y/n")
	case applying:
		if m.stopping {
			body, help = m.spin.View()+" Stopping "+sanitize.Line(m.network)+"…", "Waiting for the step that is running to end. ctrl+c again quits at once."
			break
		}
		body, help = m.spin.View()+" Applying "+sanitize.Line(m.network)+"…", "ctrl+c stops it. Only SSH nodes with systemd undo a change they can't confirm;\non other nodes an interface may stay down until the next apply."
	case done:
		body, help = m.vp.View(), "any key: back to the dashboard"
	case addingNode, connecting:
		body, help = m.form.view(), "enter "+m.form.submit+" · tab next field · ←/→ change · space check · esc cancel"
	}
	head := bold.Render("wglink") + "  " + faint.Render(m.title)
	switch {
	case m.checking:
		head += "  " + m.spin.View() + " checking"
	case !m.at.IsZero():
		head += "  " + faint.Render("checked "+m.at.Format("15:04:05"))
	}
	v := tea.NewView(head + "\n\n" + body + "\n\n" + faint.Render(help))
	v.AltScreen = true
	v.WindowTitle = "wglink"
	return v
}

func (m Model) dashboard() string {
	switch {
	case m.report == nil && m.err != nil:
		return red.Render("Couldn't check the networks: " + sanitize.Text(m.err.Error()))
	case m.report == nil:
		return "Checking your networks…"
	case len(m.report.Networks) == 0:
		return "No networks yet. Press n to add a node, and c to connect nodes."
	}
	var list []string
	for i, n := range m.report.Networks {
		ok, all := 0, len(n.Links)
		worst := engine.LinkOK
		for _, l := range n.Links {
			switch l.State {
			case engine.LinkOK:
				ok++
			case engine.LinkDown, engine.LinkMissing:
				worst = engine.LinkDown
			default:
				if worst == engine.LinkOK {
					worst = l.State
				}
			}
		}
		mark := map[engine.LinkState]string{engine.LinkOK: green.Render("✓"), engine.LinkDown: red.Render("✗")}[worst]
		if mark == "" {
			mark = yellow.Render("•")
		}
		line := fmt.Sprintf("%s %s %d/%d", mark, sanitize.Line(n.Name), ok, all)
		if i == m.sel {
			line = picked.Render(" " + line + " ")
		} else {
			line = " " + line + " "
		}
		list = append(list, line)
	}
	left := bold.Render("NETWORKS") + "\n" + strings.Join(list, "\n")
	if m.err != nil {
		left += "\n\n" + red.Render("Last check failed:\n"+sanitize.Text(m.err.Error()))
	}
	n := m.report.Networks[m.sel]
	var b bytes.Buffer
	engine.WriteStatus(&b, &engine.Report{Networks: []*engine.NetReport{n}, Errors: m.report.Errors}, m.style)
	right := strings.TrimRight(b.String(), "\n")
	gap := lipgloss.NewStyle().PaddingLeft(3)
	return lipgloss.JoinHorizontal(lipgloss.Top, left, gap.Render(right))
}
