//go:build ui

package tui

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/engine"
)

// CF-30: a form's result that comes after Esc closed the form, an apply
// that can't be stopped, and status checks that wait for the two-minute
// default.

// feed hands msg to the model as the program would, and fails the test, not
// the test binary, if the model panics.
func feed(t *testing.T, m tea.Model, msg tea.Msg) (m2 tea.Model, cmd tea.Cmd) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("the model panicked on %T: %v", msg, r)
		}
	}()
	return m.Update(msg)
}

// dashboardWith is a dashboard on f that has had its first check.
func dashboardWith(t *testing.T, f Backend, report *engine.Report) tea.Model {
	t.Helper()
	var m tea.Model = New(context.Background(), f, "x", time.Minute, false)
	m, _ = m.Update(statusMsg{r: report, at: time.Now()})
	return m
}

// TestEscThenTheSaveFails: enter on a form whose save fails, then Esc
// before the result is in, as the finding describes. The result has no
// form to show its error on, and used to dereference one that was nil.
func TestEscThenTheSaveFails(t *testing.T) {
	t.Run("add node", func(t *testing.T) {
		f := newFake(t, inventory)
		m := dashboardWith(t, f, f.report)
		m, cmd := press(t, m, char('n'))
		m = run(t, m, cmd)
		m = typeText(m, "nas") // a name that is taken, so the save fails
		m, _ = press(t, m, key(tea.KeyTab))
		m, _ = press(t, m, key(tea.KeyTab))
		m = typeText(m, "admin@nas2")
		m, save := press(t, m, key(tea.KeyEnter))
		if save == nil {
			t.Fatalf("enter didn't save:\n%s", text(m))
		}
		m, _ = press(t, m, key(tea.KeyEscape)) // the save is still on its way
		msg := save()
		if r, ok := msg.(addedMsg); !ok || r.err == nil {
			t.Fatalf("the save should fail, got %#v", msg)
		}
		m, cmd = feed(t, m, msg)
		if cmd != nil || m.(Model).screen != dashboard || m.(Model).form != nil {
			t.Errorf("after the late error: screen %d, form %v, cmd %v\n%s", m.(Model).screen, m.(Model).form, cmd != nil, text(m))
		}
	})
	t.Run("connect", func(t *testing.T) {
		f := newFake(t, inventory)
		m := dashboardWith(t, f, f.report)
		m, cmd := press(t, m, char('c'))
		m = run(t, m, cmd)
		m = typeText(m, "BAD NAME") // not a network name, so the save fails
		m, _ = press(t, m, key(tea.KeyTab))
		m, _ = press(t, m, key(tea.KeySpace))
		m, _ = press(t, m, key(tea.KeyTab))
		m, _ = press(t, m, key(tea.KeyTab))
		m, _ = press(t, m, key(tea.KeySpace))
		m, save := press(t, m, key(tea.KeyEnter))
		if save == nil {
			t.Fatalf("enter didn't save:\n%s", text(m))
		}
		m, _ = press(t, m, key(tea.KeyEscape))
		msg := save()
		if r, ok := msg.(connectedMsg); !ok || r.err == nil {
			t.Fatalf("the save should fail, got %#v", msg)
		}
		m, cmd = feed(t, m, msg)
		if cmd != nil || m.(Model).screen != dashboard || m.(Model).form != nil {
			t.Errorf("after the late error: screen %d, form %v, cmd %v\n%s", m.(Model).screen, m.(Model).form, cmd != nil, text(m))
		}
	})
}

// TestLateFormResultsChangeNoScreen: what a form's save reports after the
// form is closed doesn't move the user off the screen they are on, whether
// the result is an error or a success: a success used to put the
// dashboard up over a plan, a confirmation or an apply.
func TestLateFormResultsChangeNoScreen(t *testing.T) {
	f := newFake(t, inventory)
	f.plan = &engine.Plan{}
	report := &engine.Report{Networks: []*engine.NetReport{network("lab", engine.LinkOK)}}
	m := dashboardWith(t, f, report)
	// The user opens the node form, enters, escapes, and starts planning.
	m, cmd := press(t, m, char('n'))
	m = run(t, m, cmd)
	form := m.(Model).form
	m, _ = press(t, m, key(tea.KeyEscape))
	m, cmd = press(t, m, char('p'))
	if m.(Model).screen != planning || cmd == nil {
		t.Fatalf("not planning:\n%s", text(m))
	}
	for name, msg := range map[string]tea.Msg{
		"node added":          addedMsg{form: form, name: "ct101"},
		"node not added":      addedMsg{form: form, name: "ct101", err: errors.New("node ct101 already exists")},
		"connected":           connectedMsg{form: form, name: "lab-vps"},
		"not connected":       connectedMsg{form: form, err: errors.New("no node named x")},
		"another form's":      addedMsg{form: nodeForm(&config.Inventory{}), name: "ct101"},
		"a form-less one":     addedMsg{name: "ct101"},
		"a form-less connect": connectedMsg{name: "lab-vps"},
	} {
		m2, cmd := feed(t, m, msg)
		if got := m2.(Model); got.screen != planning || got.plan != nil || cmd != nil {
			t.Errorf("%s: screen %d (planning is %d), plan %v, cmd %v", name, got.screen, planning, got.plan, cmd != nil)
		}
	}
	// The plan still arrives for the screen it was started on.
	m = run(t, m, cmd)
	if m.(Model).screen != reviewing {
		t.Errorf("after the plan:\n%s", text(m))
	}
	// Back on the dashboard, a save that went through says so, and one that
	// failed says nothing: the form it failed on is gone.
	m, _ = press(t, m, key(tea.KeyEscape))
	m, _ = feed(t, m, addedMsg{form: form, name: "ct101", err: errors.New("node ct101 already exists")})
	m, _ = feed(t, m, connectedMsg{form: form, name: "lab-vps", err: errors.New("no node named x")})
	if note := m.(Model).note; note != "" {
		t.Errorf("a late error left the note %q", note)
	}
	m, _ = feed(t, m, addedMsg{form: form, name: "ct101"})
	if out := text(m); !strings.Contains(out, "Added node ct101.") {
		t.Errorf("on the dashboard a late success isn't mentioned:\n%s", out)
	}
	m, _ = feed(t, m, connectedMsg{form: form, name: "lab-vps"})
	if out := text(m); !strings.Contains(out, "Connected the nodes in lab-vps.") {
		t.Errorf("on the dashboard a late connect isn't mentioned:\n%s", out)
	}
}

// TestLateFormOpeningChangesNoScreen: n and c read the inventory before
// their form opens, and the user can go on before the read is back: p
// starts a plan, or the other key (or the same one again) asks for a form
// too. The reply opens a form only on the dashboard it was asked from; it
// doesn't open one over the plan, or replace the form the user is typing
// in, and a failed read says nothing elsewhere.
func TestLateFormOpeningChangesNoScreen(t *testing.T) {
	report := &engine.Report{Networks: []*engine.NetReport{network("lab", engine.LinkOK)}}

	t.Run("plan started", func(t *testing.T) {
		f := newFake(t, inventory)
		f.plan = &engine.Plan{}
		m := dashboardWith(t, f, report)
		m, open := press(t, m, char('n'))
		m, plan := press(t, m, char('p'))
		if m.(Model).screen != planning || open == nil || plan == nil {
			t.Fatalf("not planning:\n%s", text(m))
		}
		for name, msg := range map[string]tea.Msg{
			"the node form's read": open(),
			"the connect form's":   formMsg{screen: connecting, inv: &config.Inventory{}},
			"a failed read":        formMsg{screen: addingNode, err: errors.New("wglink.yaml: no such file")},
		} {
			m2, cmd := feed(t, m, msg)
			if got := m2.(Model); got.screen != planning || got.form != nil || got.note != "" || cmd != nil {
				t.Errorf("%s while planning: screen %d (planning is %d), form %v, note %q, cmd %v", name, got.screen, planning, got.form != nil, got.note, cmd != nil)
			}
		}
		// The plan still arrives for the screen it was started on.
		if m = run(t, m, plan); m.(Model).screen != reviewing {
			t.Errorf("after the plan:\n%s", text(m))
		}
	})

	for _, tc := range []struct{ name, second string }{
		{"then c", "c"},
		{"then n again", "n"},
	} {
		t.Run("n "+tc.name, func(t *testing.T) {
			m := dashboardWith(t, newFake(t, inventory), report)
			m, first := press(t, m, char('n'))
			m, second := press(t, m, char(rune(tc.second[0])))
			if first == nil || second == nil {
				t.Fatal("no read for a form")
			}
			m, _ = feed(t, m, first())
			form := m.(Model).form
			if m.(Model).screen != addingNode || form == nil {
				t.Fatalf("the first read didn't open the node form:\n%s", text(m))
			}
			m = typeText(m, "ct101")
			m2, cmd := feed(t, m, second())
			got := m2.(Model)
			if got.screen != addingNode || got.form != form || cmd != nil {
				t.Fatalf("the second read moved the form: screen %d (adding a node is %d), same form %v, cmd %v\n%s", got.screen, addingNode, got.form == form, cmd != nil, text(m2))
			}
			if name := got.form.text("name"); name != "ct101" {
				t.Errorf("the name typed is now %q", name)
			}
		})
	}
}

// TestLateResultOfAnotherFormLeavesTheOpenOne: the user closed the first
// form while it saved and opened another. The first one's result, an error
// or a success, is not for the form that is open.
func TestLateResultOfAnotherFormLeavesTheOpenOne(t *testing.T) {
	for _, tc := range []struct {
		name  string
		first string // the key that opens the form whose save is late
		nodes string // the name typed into it, "nas" is taken
	}{
		{"node added", "n", "ct101"},
		{"node not added", "n", "nas"},
		{"connected", "c", ""},
		{"not connected", "c", "BAD NAME"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, inventory)
			f.plan = &engine.Plan{}
			m := dashboardWith(t, f, f.report)
			m, cmd := press(t, m, char(rune(tc.first[0])))
			m = run(t, m, cmd)
			var save tea.Cmd
			switch tc.first {
			case "n":
				m = typeText(m, tc.nodes)
				m, _ = press(t, m, key(tea.KeyTab))
				m, _ = press(t, m, key(tea.KeyTab))
				m = typeText(m, "root@"+tc.nodes)
			default:
				m = typeText(m, tc.nodes)
				m, _ = press(t, m, key(tea.KeyTab))
				m, _ = press(t, m, key(tea.KeySpace))
				m, _ = press(t, m, key(tea.KeyTab))
				m, _ = press(t, m, key(tea.KeyTab))
				m, _ = press(t, m, key(tea.KeySpace))
			}
			m, save = press(t, m, key(tea.KeyEnter))
			if save == nil {
				t.Fatalf("enter didn't save:\n%s", text(m))
			}
			m, _ = press(t, m, key(tea.KeyEscape))
			// The other form: the one that isn't the first.
			second := map[string]rune{"n": 'c', "c": 'n'}[tc.first]
			m, cmd = press(t, m, char(second))
			m = run(t, m, cmd)
			open, want := m.(Model).form, m.(Model).screen
			if open == nil {
				t.Fatalf("the second form didn't open:\n%s", text(m))
			}
			m, cmd = feed(t, m, save())
			got := m.(Model)
			if got.form != open || got.screen != want || cmd != nil {
				t.Errorf("after the late result: screen %d (want %d), form kept %v, cmd %v\n%s",
					got.screen, want, got.form == open, cmd != nil, text(m))
			} else if got.form.err != "" {
				t.Errorf("the late result put %q on the open form", got.form.err)
			}
		})
	}
}

// slowApply is a backend whose apply runs until its context ends, as one
// that waits on a node does.
type slowApply struct {
	*fake
	started chan struct{}
	once    sync.Once
}

func (s *slowApply) Plan(_ context.Context, network string) (*Planned, error) {
	return &Planned{Plan: s.plan, Apply: func(ctx context.Context, logf engine.Logf) error {
		logf("pve1: updated live wg-%s", network)
		s.once.Do(func() { close(s.started) })
		<-ctx.Done()
		return fmt.Errorf("nas: %w", ctx.Err())
	}}, nil
}

// TestCtrlCStopsAnApply: during an apply, ctrl+c stops it, as it does
// "wglink apply", and waits for it to end; a second one leaves the
// dashboard; any other key does nothing. The apply is the engine's, which
// is built to be cut off at any step: SSH nodes with systemd undo what they
// can't confirm, and TestKillApplyAtAnyMoment runs it again after a
// SIGTERM, the signal that ends "wglink apply" the same way, at every step.
func TestCtrlCStopsAnApply(t *testing.T) {
	plan := &engine.Plan{Networks: []*engine.NetPlan{{
		Name: "lab", Iface: "wg-lab", Subnet: netip.MustParsePrefix("10.99.0.0/24"), Port: 51820,
		Members: []*engine.MemberPlan{{Node: "pve1", Addr: netip.MustParseAddr("10.99.0.1"), Action: engine.Live, Reasons: []string{"add peer nas"}}},
	}}}
	f := &fake{report: &engine.Report{Networks: []*engine.NetReport{network("lab", engine.LinkOK)}}, plan: plan}
	b := &slowApply{fake: f, started: make(chan struct{})}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	var m tea.Model = New(ctx, b, "x", time.Minute, false)
	m, _ = m.Update(statusMsg{r: f.report, at: time.Now()})
	m, cmd := press(t, m, char('p'))
	m = run(t, m, cmd)
	m, _ = press(t, m, char('a'))
	m, apply := press(t, m, char('y'))
	if !strings.Contains(text(m), "ctrl+c stops it") {
		t.Errorf("the help doesn't say how to stop:\n%s", text(m))
	}
	// Only an SSH node with systemd has the timer that undoes a change it
	// can't confirm; the help mustn't promise that of every node.
	if !strings.Contains(text(m), "SSH nodes with systemd undo") || !strings.Contains(text(m), "may stay down until the next apply") {
		t.Errorf("the help doesn't say which nodes undo a change:\n%s", text(m))
	}
	// A terminal shows a line only up to its width.
	for _, line := range strings.Split(text(m), "\n") {
		if n := utf8.RuneCountInString(line); n > 80 {
			t.Errorf("a line of %d characters is cut short on an 80-column terminal: %q", n, line)
		}
	}
	result := make(chan tea.Msg, 1)
	go func() { result <- apply() }()
	<-b.started

	for _, k := range []tea.KeyPressMsg{char('q'), key(tea.KeyEscape), key(tea.KeyEnter), char('y')} {
		if m, cmd := press(t, m, k); cmd != nil || m.(Model).screen != applying || m.(Model).stopping || strings.Contains(text(m), "Stopping") {
			t.Fatalf("%v during an apply: screen %d, cmd %v, stopping %v", k, m.(Model).screen, cmd != nil, m.(Model).stopping)
		}
	}
	ctrlC := tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	m, cmd = press(t, m, ctrlC)
	if cmd != nil || m.(Model).screen != applying || !strings.Contains(text(m), "Stopping lab") {
		t.Fatalf("after the first ctrl+c: screen %d, cmd %v\n%s", m.(Model).screen, cmd != nil, text(m))
	}
	if ctx.Err() != nil {
		t.Error("the dashboard's own context ended with the apply")
	}
	// It ends on its own, now that its context is done.
	var msg tea.Msg
	select {
	case msg = <-result:
	case <-time.After(10 * time.Second):
		t.Fatal("ctrl+c didn't stop the apply")
	}
	// A second ctrl+c, before the result is in, leaves the dashboard.
	if _, quit := press(t, m, ctrlC); quit == nil || quit() != tea.Quit() {
		t.Error("a second ctrl+c doesn't quit")
	}
	m, _ = m.Update(msg)
	out := text(m)
	if m.(Model).screen != done || !strings.Contains(out, "pve1: updated live wg-lab") || !strings.Contains(out, "Apply stopped by ctrl+c: nas: context canceled") || strings.Contains(out, "Apply failed") {
		t.Errorf("after the apply ended (screen %d):\n%s", m.(Model).screen, out)
	}
	if m.(Model).stopping || m.(Model).cancel != nil {
		t.Error("the model still holds the apply it stopped")
	}
	if m, cmd = press(t, m, key(tea.KeyEnter)); m.(Model).screen != dashboard || cmd == nil {
		t.Error("a key after a stopped apply doesn't go back and check again")
	}
}

// TestFailedApplyIsNotCalledStopped: an apply that fails by itself still
// says it failed.
// TestApplyEndsWithTheProgram: an apply's context comes from the one the
// dashboard was started with, which "wglink ui" ends on SIGINT and SIGTERM
// (signal.NotifyContext in the root command). So SIGTERM to the dashboard
// stops an apply that is running, as it stops "wglink apply", before the
// program ends; with a context of its own the apply went on.
func TestApplyEndsWithTheProgram(t *testing.T) {
	plan := &engine.Plan{Networks: []*engine.NetPlan{{
		Name: "lab", Iface: "wg-lab", Subnet: netip.MustParsePrefix("10.99.0.0/24"), Port: 51820,
		Members: []*engine.MemberPlan{{Node: "pve1", Addr: netip.MustParseAddr("10.99.0.1"), Action: engine.Live, Reasons: []string{"add peer nas"}}},
	}}}
	f := &fake{report: &engine.Report{Networks: []*engine.NetReport{network("lab", engine.LinkOK)}}, plan: plan}
	b := &slowApply{fake: f, started: make(chan struct{})}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	var m tea.Model = New(ctx, b, "x", time.Minute, false)
	m, _ = m.Update(statusMsg{r: f.report, at: time.Now()})
	m, cmd := press(t, m, char('p'))
	m = run(t, m, cmd)
	m, _ = press(t, m, char('a'))
	_, apply := press(t, m, char('y'))
	if apply == nil {
		t.Fatal("no apply")
	}
	result := make(chan tea.Msg, 1)
	go func() { result <- apply() }()
	<-b.started
	stop() // what SIGTERM does to the program's context
	select {
	case msg := <-result:
		if r, ok := msg.(applyMsg); !ok || !errors.Is(r.err, context.Canceled) {
			t.Errorf("the apply ended with %#v; want its context canceled", msg)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the apply went on after the dashboard's context ended")
	}
}

func TestFailedApplyIsNotCalledStopped(t *testing.T) {
	var m tea.Model = New(context.Background(), &fake{report: &engine.Report{}}, "x", time.Minute, false)
	m, _ = m.Update(applyMsg{log: []string{"pve1: removed wg-old"}, err: errors.New("nas: connection refused")})
	if out := text(m); !strings.Contains(out, "Apply failed: nas: connection refused") || strings.Contains(out, "stopped") {
		t.Errorf("a failed apply:\n%s", out)
	}
}

// hanging is a lab of two exec nodes that never answer.
func hanging(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	yaml := `version: 1
nodes:
  a: {exec: [sh, -c, "exec sleep 60"], endpoint: 192.0.2.1}
  b: {exec: [sh, -c, "exec sleep 60"], endpoint: 192.0.2.2}
networks:
  lab: {members: [a, b]}
`
	if err := os.WriteFile(filepath.Join(dir, config.FileName), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestStatusChecksUseTheStatusTimeout: the dashboard bounds each node's
// answer with the timeout "wglink status" uses, not the two minutes that
// plan and apply have, so a dead node doesn't hold up the dashboard.
func TestStatusChecksUseTheStatusTimeout(t *testing.T) {
	if engine.StatusTimeout != 30*time.Second {
		t.Errorf("engine.StatusTimeout = %v, want the CLI's 30s", engine.StatusTimeout)
	}
	if got := Engine(t.TempDir()).(engineBackend).statusTimeout; got != engine.StatusTimeout {
		t.Errorf("the dashboard's status timeout is %v, want engine.StatusTimeout (%v)", got, engine.StatusTimeout)
	}
	// With the timeout short, a node that never answers is unreachable
	// after it, and the check doesn't wait for anything longer.
	be := engineBackend{dir: hanging(t), statusTimeout: 300 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	r, err := be.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("status took %v with a 300ms timeout", took)
	}
	if len(r.Networks) != 1 || len(r.Errors) != 2 {
		t.Fatalf("report: %d networks, errors %v; want both nodes unreachable", len(r.Networks), r.Errors)
	}
	for node, err := range r.Errors {
		if !strings.Contains(err.Error(), "deadline exceeded") {
			t.Errorf("%s: %v, want the timeout", node, err)
		}
	}
}
