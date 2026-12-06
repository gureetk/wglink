//go:build ui

package tui

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/gureetk/wglink/internal/engine"
	"github.com/gureetk/wglink/internal/nodetest"
)

// sgr matches the select-graphic-rendition sequences the dashboard's own
// styles print: colors, bold and faint. Conceal (8), which hides text, is
// never one of them.
var sgr = regexp.MustCompile(`\x1b\[(?:(?:[0-79]|[1-9][0-9]+)(?:;[0-9]+)*)?m`)

// mustBeInert fails the test if the dashboard shows, besides its own
// styles, anything a terminal acts on, or doesn't show "MARK".
func mustBeInert(t *testing.T, what string, m tea.Model) {
	t.Helper()
	raw := m.View().Content
	if bad := nodetest.Inert(sgr.ReplaceAllString(raw, ""), true); bad != "" {
		t.Errorf("%s shows %s:\n%q", what, bad, raw)
	}
	if !strings.Contains(raw, "MARK") {
		t.Errorf("%s doesn't show the text:\n%q", what, raw)
	}
}

// TestDashboardIsSanitised (CF-11): names and messages that come from
// nodes or the state file reach the dashboard only through the sanitiser:
// a network's name and members, a link's note, a node's error, a failed
// check, a plan's problems, warnings and removals, a failed plan, and the
// lines and error of an apply.
func TestDashboardIsSanitised(t *testing.T) {
	for _, h := range nodetest.Hostile {
		t.Run(h.Name, func(t *testing.T) {
			text := "MARK " + h.Text
			n := network("lab", engine.LinkDown)
			n.Name = "lab " + text
			n.Members[1].Node = text
			n.Links[0].B, n.Links[0].Note = text, text
			report := &engine.Report{Networks: []*engine.NetReport{n}, Errors: map[string]error{text: errors.New(text)}}
			plan := &engine.Plan{
				Networks: []*engine.NetPlan{{
					Name: n.Name, Iface: text, Subnet: netip.MustParsePrefix("10.99.0.0/24"), Port: 51820,
					Members: []*engine.MemberPlan{{Node: text, Addr: netip.MustParseAddr("10.99.0.1"), Action: engine.Live, Reasons: []string{text}}},
				}},
				Removals: []*engine.Removal{{Node: text, Iface: text, Reason: text}},
				Warnings: []string{text},
			}
			f := &fake{report: report, plan: plan}
			ctx := context.Background()

			var m tea.Model = New(ctx, f, "x", time.Minute, true)
			m, _ = m.Update(statusMsg{r: report, at: time.Now()})
			mustBeInert(t, "the dashboard", m)
			// A name with a newline stays on its line, with the newline as "\n".
			if strings.Contains(text, "\n") && !strings.Contains(m.View().Content, strings.ReplaceAll(text, "\n", `\n`)) {
				t.Errorf("the dashboard doesn't show a name with a newline on one line:\n%s", m.View().Content)
			}
			m, _ = m.Update(statusMsg{err: errors.New(text), at: time.Now()})
			mustBeInert(t, "a failed check", m)

			m, cmd := press(t, m, char('p'))
			mustBeInert(t, "planning", m)
			m = run(t, m, cmd)
			mustBeInert(t, "the plan", m)
			m, _ = press(t, m, char('a'))
			mustBeInert(t, "the question", m)
			m, cmd = press(t, m, char('y'))
			mustBeInert(t, "applying", m)
			m = run(t, m, cmd)
			mustBeInert(t, "apply's lines", m)
			m, _ = m.Update(applyMsg{log: []string{text}, err: errors.New(text)})
			mustBeInert(t, "a failed apply", m)

			m = New(ctx, f, "x", time.Minute, true)
			m, _ = m.Update(statusMsg{err: errors.New(text), at: time.Now()})
			mustBeInert(t, "a first check that failed", m)
			m, _ = m.Update(statusMsg{r: report, at: time.Now()})
			m, _ = press(t, m, char('p'))
			mustBeInert(t, "a failed plan", run(t, m, func() tea.Msg { return planMsg{err: errors.New(text)} }))
		})
	}
}
