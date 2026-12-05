package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/state"
)

// CF-05: a change that wasn't confirmed shows in the next plan, and what
// the node's timer goes back to is the last confirmed config and how the
// interface was then, whatever was tried in between.

// lose cuts new connections to the named nodes, so that their changes
// can't be confirmed; reach brings them back.
func (l *lab) lose(names ...string) {
	l.sshLike(func(string) runner.Runner { return lostRunner{} }, names...)
}

func (l *lab) reach(names ...string) {
	l.sshLike(func(name string) runner.Runner { return l.fakes[name].Runner() }, names...)
}

// applyErr plans and applies, and returns the apply's error.
func (l *lab) applyErr(yaml string, opts Options) error {
	l.t.Helper()
	s, p := l.plan(yaml, opts)
	if len(p.Problems) > 0 {
		l.t.Fatalf("problems: %v", p.Problems)
	}
	return s.Apply(ctx, p, func(string, ...any) {})
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

// shown is a file in a fake's config directory without its keys, for a
// test's log.
func (l *lab) shown(nodeName, name string) string {
	b, _ := os.ReadFile(filepath.Join(l.fakes[nodeName].Dir, name))
	var keep []string
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "PrivateKey") && !strings.HasPrefix(line, "PresharedKey") {
			keep = append(keep, line)
		}
	}
	return strings.Join(keep, "\n")
}

const (
	// pve1 last, so that its confirmation is the last step of an apply.
	nasFirst   = base + "  lab: {members: [nas, pve1]}\n"
	nasFirst25 = base + "  lab: {members: [nas, pve1], keepalive: 25}\n"
)

// TestPendingChangeShowsInPlan: (a) after a confirmation that failed, the
// node holds the new config, so comparing configs finds nothing to do.
// Before, the next plan said so, and an apply inside the window recorded
// the config as applied while the timer went on to undo it.
func TestPendingChangeShowsInPlan(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(nasFirst, Options{})
	before := l.conf("pve1", "wg-lab")
	f := l.fakes["pve1"]

	l.lose("pve1")
	if err := l.applyErr(nasFirst25, Options{}); err == nil || !strings.Contains(err.Error(), "couldn't confirm the change to wg-lab on pve1") {
		t.Fatalf("apply = %v", err)
	}
	if !f.Timer("wg-lab") {
		t.Fatal("no timer after the failed confirmation")
	}

	// The connection is back, inside the window.
	l.reach("pve1")
	_, p := l.plan(nasFirst25, Options{})
	m := members(p, "lab")["pve1"]
	if p.Empty() || m.Action != Live || !strings.HasPrefix(reasons(m), "settle a change that wasn't confirmed") || m.Drift {
		t.Errorf("plan inside the window: action %v, reasons %q, drift %v\n%s", m.Action, reasons(m), m.Drift, render(p))
	}
	const armed = "pve1: an earlier apply changed wg-lab there and couldn't confirm it; pve1 undoes that change when its timer runs out, 1m0s after that apply at the latest, unless an apply settles it first"
	if !said(p.Warnings, armed) {
		t.Errorf("warnings: %q", p.Warnings)
	}
	if members(p, "lab")["nas"].Action != Keep {
		t.Errorf("nas, which was confirmed: %v", members(p, "lab")["nas"].Action)
	}
	// A plan that leaves pve1 out says so too.
	_, p = l.plan(nasFirst25, Options{Nodes: []string{"nas"}})
	if !said(p.Warnings, armed) {
		t.Errorf("warnings with pve1 not selected: %q", p.Warnings)
	}
	// So does a plan for the inventory as it was: the node doesn't hold it.
	_, p = l.plan(nasFirst, Options{})
	if m := members(p, "lab")["pve1"]; m.Action == Keep || m.Drift || !said(p.Warnings, armed) {
		t.Errorf("plan for the old inventory: action %v, drift %v, warnings %q", m.Action, m.Drift, p.Warnings)
	}

	// The timer is lost, as when the node restarts: the change stays.
	timer := filepath.Join(f.Stub, "timers", "wglink-revert-wg-lab.timer")
	kept, err := os.ReadFile(timer)
	if err != nil {
		t.Fatal(err)
	}
	f.LoseTimer("wg-lab")
	_, p = l.plan(nasFirst25, Options{})
	if m := members(p, "lab")["pve1"]; m.Action != Live || !said(p.Warnings, "pve1: an earlier apply changed wg-lab there and couldn't confirm it, and the timer that would have undone the change is gone, as after pve1 restarted; the change stays, unconfirmed, until an apply settles it") {
		t.Errorf("plan with the timer lost: action %v, warnings %q", m.Action, p.Warnings)
	}
	f.WriteStub(filepath.Join("timers", "wglink-revert-wg-lab.timer"), string(kept))

	// Applying again settles it: confirmed, recorded, and no timer left
	// to undo it.
	l.apply(nasFirst25, Options{})
	if f.Timer("wg-lab") {
		t.Error("a timer is still set after the apply that confirmed the change")
	}
	st, _ := state.Load(l.dir)
	if _, p := l.plan(nasFirst25, Options{}); !p.Empty() || len(p.Warnings) > 0 || st.Networks["lab"].Members["pve1"].Applied == "" {
		t.Errorf("plan after the change was settled:\n%s\nwarnings %q", render(p), p.Warnings)
	}
	if !strings.Contains(l.conf("pve1", "wg-lab"), "PersistentKeepalive = 25") {
		t.Error("the settled change is not in place")
	}
	prev, _ := os.ReadFile(filepath.Join(f.Dir, "wg-lab.conf.prev"))
	if string(prev) != before {
		t.Errorf(".prev is not the config before the change:\n%s", l.shown("pve1", "wg-lab.conf.prev"))
	}
}

// TestTimerRunsOutBetweenPlanAndApply: a change that needs a restart (an
// MTU; an address does the same) couldn't be confirmed. A plan inside the
// minute finds the new config on the node and plans to settle it with a
// live write. Then the node's timer runs out before that plan is applied,
// as when its prompt is left waiting, and the node is back on the old
// config and the old MTU. Before, the apply wrote the new config over the
// restored one and loaded it with "wg syncconf", which sets no MTU: the
// file said 1380, the interface kept what it had, the state file recorded
// the new config, and the next plan said everything was up to date. Now
// the node refuses the write, and the next plan is a restart.
func TestTimerRunsOutBetweenPlanAndApply(t *testing.T) {
	const withMTU = base + "  lab: {members: [nas, pve1], mtu: 1380}\n"
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(nasFirst, Options{})
	confirmed := l.conf("pve1", "wg-lab")
	f := l.fakes["pve1"]
	st, _ := state.Load(l.dir)
	applied := st.Networks["lab"].Members["pve1"].Applied

	l.lose("pve1")
	if err := l.applyErr(withMTU, Options{}); err == nil || !strings.Contains(err.Error(), "couldn't confirm the change to wg-lab on pve1") {
		t.Fatalf("apply = %v", err)
	}
	if !strings.Contains(l.conf("pve1", "wg-lab"), "MTU = 1380") {
		t.Fatal("the unconfirmed change is not in place")
	}
	l.reach("pve1")
	s, p := l.plan(withMTU, Options{})
	if m := members(p, "lab")["pve1"]; m.Action != Live || reasons(m) != "settle a change that wasn't confirmed" || len(p.Problems) > 0 {
		t.Fatalf("plan inside the minute: action %v, reasons %q, problems %q", m.Action, reasons(m), p.Problems)
	}

	// The plan waits to be applied; the minute passes.
	f.FireRevert("wg-lab")
	if l.conf("pve1", "wg-lab") != confirmed {
		t.Fatal("the timer didn't put the confirmed config back")
	}
	logged := len(f.Log())
	err := s.Apply(ctx, p, func(string, ...any) {})
	did := f.Log()[logged:]
	if err == nil || !strings.Contains(err.Error(), "writing wg-lab on pve1: ") ||
		!strings.Contains(err.Error(), "wg-lab.conf changed on this node after wglink planned this change, as when the node undoes a change that wasn't confirmed, so wglink changed nothing; plan again") {
		t.Errorf("apply after the timer ran out = %v", err)
	}
	if l.conf("pve1", "wg-lab") != confirmed {
		t.Errorf("the apply wrote over the config the timer had put back:\n%s", l.shown("pve1", "wg-lab.conf"))
	}
	for _, cmd := range []string{"syncconf", "restart", "systemd-run"} {
		if strings.Contains(did, cmd) {
			t.Errorf("the apply ran %q on pve1:\n%s", cmd, did)
		}
	}
	if st, _ = state.Load(l.dir); st.Networks["lab"].Members["pve1"].Applied != applied {
		t.Error("the state file records the config with the new MTU as applied")
	}

	// Planned again, from the config that is there now: a restart.
	_, p = l.plan(withMTU, Options{})
	if m := members(p, "lab")["pve1"]; m.Action != Restart || reasons(m) != "mtu auto -> 1380" || len(p.Warnings) > 0 {
		t.Errorf("the next plan: action %v, reasons %q, warnings %q\n%s", m.Action, reasons(m), p.Warnings, render(p))
	}
	logged = len(f.Log())
	l.apply(withMTU, Options{})
	if did := f.Log()[logged:]; !strings.Contains(l.conf("pve1", "wg-lab"), "MTU = 1380") || !strings.Contains(did, "systemctl restart wg-quick@wg-lab.service") || strings.Contains(did, "syncconf") {
		t.Errorf("the next apply should restart wg-lab with the new MTU:\n%s\n%s", l.shown("pve1", "wg-lab.conf"), did)
	}
	if _, p := l.plan(withMTU, Options{}); !p.Empty() || len(p.Warnings) > 0 {
		t.Errorf("plan at the end:\n%s\nwarnings %q", render(p), p.Warnings)
	}
}

// TestConfigEditedBetweenPlanAndApply: the same refusal covers a config
// that someone changes on the node after the plan was made: a live write
// would put wglink's file over the edit and load only peers and keys, so
// an MTU or address the edit set would stay on the interface unseen.
func TestConfigEditedBetweenPlanAndApply(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(nasFirst, Options{})
	f := l.fakes["pve1"]
	s, p := l.plan(nasFirst25, Options{})
	if m := members(p, "lab")["pve1"]; m.Action != Live {
		t.Fatalf("plan: action %v, reasons %q", m.Action, reasons(m))
	}
	edited := strings.Replace(l.conf("pve1", "wg-lab"), "ListenPort = ", "MTU = 1300\nListenPort = ", 1)
	f.WriteFile("wg-lab.conf", edited)
	logged := len(f.Log())
	var log []string
	err := s.Apply(ctx, p, func(format string, a ...any) { log = append(log, fmt.Sprintf(format, a...)) })
	if err == nil || !strings.Contains(err.Error(), "wg-lab.conf changed on this node after wglink planned this change") {
		t.Errorf("apply = %v", err)
	}
	if did := f.Log()[logged:]; l.conf("pve1", "wg-lab") != edited || strings.Contains(did, "syncconf") {
		t.Errorf("the apply changed pve1:\n%s\n%s", l.shown("pve1", "wg-lab.conf"), did)
	}
	// nas came first and was not edited.
	if len(log) != 1 || log[0] != "nas: updated live wg-lab" {
		t.Errorf("apply's log: %q", log)
	}
	// The next plan sees the edit and plans from it.
	_, p = l.plan(nasFirst25, Options{})
	if m := members(p, "lab")["pve1"]; m.Action != Restart || !m.Drift {
		t.Errorf("the next plan: action %v, drift %v, reasons %q", m.Action, m.Drift, reasons(m))
	}
	l.apply(nasFirst25, Options{})
	if conf := l.conf("pve1", "wg-lab"); strings.Contains(conf, "MTU") || !strings.Contains(conf, "PersistentKeepalive = 25") {
		t.Errorf("after the next apply:\n%s", l.shown("pve1", "wg-lab.conf"))
	}
}

// TestWhatTheTimerCantPutBack: "apply --adopt" replaces a WireGuard
// interface that runs without a config in the node's directory. The
// node's timer for that change can only take wglink's interface down
// again: there is no config to start the earlier one from. The plan says
// so where --adopt is decided on, and apply's error says what the timer
// does. Before, the error for every change that couldn't be confirmed was
// "puts the previous config back", also for an interface the change had
// set up, and nothing warned of the one change the timer can't undo.
func TestWhatTheTimerCantPutBack(t *testing.T) {
	l := newLab(t, "nas", "pve1")
	l.apply(nasFirst, Options{})
	f := l.fakes["pve1"]
	// pve1's interface becomes one that runs without a config there.
	for _, name := range []string{"wg-lab.conf", "wg-lab.conf.prev"} {
		os.Remove(filepath.Join(f.Dir, name))
	}
	if !f.Up("wg-lab") {
		t.Fatal("setup: wg-lab is not up")
	}
	const warning = "pve1: --adopt replaces the wg-lab that is running there, and that can't be undone: if the change cuts wglink off from pve1, its timer takes wglink's wg-lab down again, and the one that ran before doesn't come back, since wglink has no config to start it from"

	// Where the timer is set: pve1 reached over SSH. With the problem
	// that names --adopt, and with --adopt given.
	l.reach("pve1")
	if _, p := l.plan(nasFirst, Options{}); len(p.Problems) != 1 || !strings.Contains(p.Problems[0], "rerun with --adopt to replace it") || !said(p.Warnings, warning) {
		t.Errorf("plan without --adopt: problems %q, warnings %q", p.Problems, p.Warnings)
	}
	if _, p := l.plan(nasFirst, Options{Adopt: true}); len(p.Problems) > 0 || !said(p.Warnings, warning) {
		t.Errorf("plan with --adopt: problems %q, warnings %q", p.Problems, p.Warnings)
	}
	// Not where no timer is set.
	if _, p := l.plan(nasFirst, Options{Adopt: true, NoRevert: true}); said(p.Warnings, "can't be undone") {
		t.Errorf("plan with --no-revert: warnings %q", p.Warnings)
	}
	l.fresh = nil
	if _, p := l.plan(nasFirst, Options{Adopt: true}); said(p.Warnings, "can't be undone") {
		t.Errorf("plan for a node that isn't reached over SSH: warnings %q", p.Warnings)
	}

	l.lose("pve1")
	err := l.applyErr(nasFirst, Options{Adopt: true})
	const undo = "couldn't confirm the change to wg-lab on pve1, so pve1 takes wglink's wg-lab down within 1m0s and deletes its config; the wg-lab that ran there before, which --adopt replaced, doesn't come back, since wglink has no config to start it from: "
	if err == nil || !strings.Contains(err.Error(), undo) {
		t.Errorf("apply --adopt = %v", err)
	}
	// A second try inside the minute: the node still goes by the first.
	err = l.applyErr(nasFirst, Options{Adopt: true})
	const first = "couldn't confirm the change to wg-lab on pve1, so pve1 goes back within 1m0s to what it had before the first change that wasn't confirmed: the config from then, or no wg-lab if that change set it up: "
	if err == nil || !strings.Contains(err.Error(), first) {
		t.Errorf("the second apply --adopt = %v", err)
	}
	// What the timer then does is what the errors said. That the earlier
	// interface stays down is as it was before; it is said now.
	f.FireRevert("wg-lab")
	if f.Up("wg-lab") || exists(filepath.Join(f.Dir, "wg-lab.conf")) {
		t.Errorf("after the timer: wg-lab up %v, config there %v; the texts under test say neither is left", f.Up("wg-lab"), exists(filepath.Join(f.Dir, "wg-lab.conf")))
	}

	// An interface the change set up, with nothing there before.
	const withPi = base + "  lab: {members: [nas, pve1]}\n  two: {members: [nas, pve1]}\n"
	l.reach("pve1")
	l.apply(nasFirst, Options{})
	_, p := l.plan(withPi, Options{})
	if said(p.Warnings, "can't be undone") || len(p.Problems) > 0 {
		t.Errorf("plan for a new interface: problems %q, warnings %q", p.Problems, p.Warnings)
	}
	l.lose("pve1")
	err = l.applyErr(withPi, Options{})
	if err == nil || !strings.Contains(err.Error(), "couldn't confirm the change to wg-two on pve1, so pve1 takes wg-two down again within 1m0s and deletes its config: ") {
		t.Errorf("apply of a new interface = %v", err)
	}
	f.FireRevert("wg-two")
	if f.Up("wg-two") || exists(filepath.Join(f.Dir, "wg-two.conf")) || !f.Up("wg-lab") {
		t.Errorf("after the timer: wg-two up %v, config there %v, wg-lab up %v", f.Up("wg-two"), exists(filepath.Join(f.Dir, "wg-two.conf")), f.Up("wg-lab"))
	}
}

// TestRearmKeepsConfirmed: (b) two changes in a row that couldn't be
// confirmed. Before, the second took the first, unconfirmed one as its
// backup and as .prev, and the timer put that one back.
func TestRearmKeepsConfirmed(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(labNet, Options{})
	confirmed := l.conf("pve1", "wg-lab")
	f := l.fakes["pve1"]
	st, _ := state.Load(l.dir)
	applied := st.Networks["lab"].Members["pve1"].Applied

	l.lose("pve1")
	for _, ka := range []string{"25", "30"} {
		if err := l.applyErr(base+"  lab: {members: [pve1, nas], keepalive: "+ka+"}\n", Options{}); err == nil {
			t.Fatal("the confirmation didn't fail")
		}
	}
	if !strings.Contains(l.conf("pve1", "wg-lab"), "PersistentKeepalive = 30") || !f.Timer("wg-lab") {
		t.Fatal("the second change should be in place with a timer")
	}
	for _, name := range []string{"wg-lab.conf.revert", "wg-lab.conf.prev"} {
		if b, err := os.ReadFile(filepath.Join(f.Dir, name)); err == nil && strings.Contains(string(b), "PersistentKeepalive") {
			t.Errorf("%s holds a config that was never confirmed", name)
		}
	}
	f.FireRevert("wg-lab")
	if got := l.conf("pve1", "wg-lab"); got != confirmed {
		t.Errorf("after the timer the config is not the confirmed one:\n%s", l.shown("pve1", "wg-lab.conf"))
	}
	st, _ = state.Load(l.dir)
	if st.Networks["lab"].Members["pve1"].Applied != applied {
		t.Error("state records a change that wasn't confirmed")
	}
	l.reach("pve1")
	if _, p := l.plan(labNet, Options{}); !p.Empty() || len(p.Warnings) > 0 {
		t.Errorf("plan after the timer:\n%s\nwarnings %q", render(p), p.Warnings)
	}
}

// TestLoadFailureThenRetry: (b) and (e) without any lost connection. A
// config that doesn't load leaves the node's timer set; the error says so,
// and a second try inside the window keeps the last good config as the one
// the timer puts back. Before, the error said nothing of the timer, and
// the second try made the failing config the backup.
func TestLoadFailureThenRetry(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.reach("pve1")
	l.apply(labNet, Options{})
	good := l.conf("pve1", "wg-lab")
	f := l.fakes["pve1"]
	moved := base + "  lab: {members: [pve1, nas], port: 51999}\n"

	f.WriteStub("fail", "")
	for try := 1; try <= 2; try++ {
		err := l.applyErr(moved, Options{})
		if err == nil || !strings.Contains(err.Error(), "writing wg-lab on pve1: ") ||
			!strings.Contains(err.Error(), "wg-quick@wg-lab.service failed to start; pve1 had set its timer by then, and undoes the change within 1m0s") {
			t.Fatalf("try %d: apply = %v", try, err)
		}
		if !f.Timer("wg-lab") {
			t.Fatalf("try %d: no timer", try)
		}
		if rev, _ := os.ReadFile(filepath.Join(f.Dir, "wg-lab.conf.revert")); string(rev) != good {
			t.Errorf("try %d: the backup is not the last good config:\n%s", try, l.shown("pve1", "wg-lab.conf.revert"))
		}
		f.SetDown("wg-lab") // as a start that failed leaves it
		_, p := l.plan(moved, Options{})
		if m := members(p, "lab")["pve1"]; m.Action == Keep || !strings.HasPrefix(reasons(m), "settle a change that wasn't confirmed") {
			t.Errorf("try %d: plan afterwards: %v %q", try, m.Action, reasons(m))
		}
	}
	os.Remove(filepath.Join(f.Stub, "fail"))
	f.FireRevert("wg-lab")
	if l.conf("pve1", "wg-lab") != good || !f.Up("wg-lab") {
		t.Errorf("after the timer: up %v, config:\n%s", f.Up("wg-lab"), l.shown("pve1", "wg-lab.conf"))
	}

	// Without a timer, the error is the plain one.
	l.fresh = nil
	f.WriteStub("fail", "")
	if err := l.applyErr(moved, Options{}); err == nil || strings.Contains(err.Error(), "timer") {
		t.Errorf("apply without a timer = %v", err)
	}
}

// TestRevertLeavesAStoppedInterfaceStopped: (c) the plan's exit: undoing a
// change restores what was there, also when that was "down". Before, the
// timer's script always restarted the unit, and it stayed enabled.
func TestRevertLeavesAStoppedInterfaceStopped(t *testing.T) {
	for _, c := range []struct {
		name    string
		stop    []string
		enabled bool
	}{
		{"stopped", []string{"stop", "wg-quick@wg-lab.service"}, true},
		{"stopped and disabled", []string{"disable", "--now", "wg-quick@wg-lab.service"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas", "pi")
			l.apply(labNet, Options{})
			before := l.conf("pve1", "wg-lab")
			f := l.fakes["pve1"]
			f.Systemctl(c.stop...) // by whoever looks after the machine

			l.lose("pve1")
			changed := base + "  lab: {members: [pve1, nas], keepalive: 25}\n"
			_, p := l.plan(changed, Options{})
			if m := members(p, "lab")["pve1"]; m.Action == Keep {
				t.Fatalf("plan:\n%s", render(p))
			}
			if err := l.applyErr(changed, Options{}); err == nil {
				t.Fatal("the confirmation didn't fail")
			}
			if !f.Up("wg-lab") || !f.Enabled("wg-lab") {
				t.Fatalf("the change should have started wg-lab: up %v, enabled %v", f.Up("wg-lab"), f.Enabled("wg-lab"))
			}
			f.FireRevert("wg-lab")
			if f.Up("wg-lab") || f.Active("wg-lab") {
				t.Errorf("after the timer wg-lab is up %v, its unit active %v; it was stopped before the change", f.Up("wg-lab"), f.Active("wg-lab"))
			}
			if f.Enabled("wg-lab") != c.enabled {
				t.Errorf("after the timer the unit is enabled %v; before the change %v", f.Enabled("wg-lab"), c.enabled)
			}
			if l.conf("pve1", "wg-lab") != before {
				t.Errorf("after the timer:\n%s", l.shown("pve1", "wg-lab.conf"))
			}
		})
	}
}

// TestPSKFilesKeptUntilConfirmed: (d) turning preshared keys off deleted
// the key files before the change was confirmed, so the config the timer
// put back named keys the node no longer had on file, and the next apply
// had to make new ones for both ends.
func TestPSKFilesKeptUntilConfirmed(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	withPSK := base + "  lab: {members: [pve1, nas], psk: true}\n"
	l.apply(withPSK, Options{})
	f := l.fakes["pve1"]
	file := filepath.Join(f.Dir, "wg-lab.psk.nas")
	key := l.psk("pve1", "nas")
	if key == "" {
		t.Fatal("no key file after the first apply")
	}

	l.lose("pve1")
	if err := l.applyErr(labNet, Options{}); err == nil { // psk off
		t.Fatal("the confirmation didn't fail")
	}
	if strings.Contains(l.conf("pve1", "wg-lab"), "PresharedKey") {
		t.Fatal("the change is not in place")
	}
	if l.psk("pve1", "nas") != key {
		t.Error("the key file went before the change was confirmed")
	}
	f.FireRevert("wg-lab")
	if !strings.Contains(l.conf("pve1", "wg-lab"), "PresharedKey = "+key+"\n") || l.psk("pve1", "nas") != key {
		t.Errorf("after the timer: key file there %v", exists(file))
	}
	l.reach("pve1")
	if _, p := l.plan(withPSK, Options{}); !p.Empty() {
		t.Errorf("plan with preshared keys, after the timer:\n%s", render(p))
	}

	// Confirmed, the file goes.
	l.apply(labNet, Options{})
	if exists(file) || exists(filepath.Join(l.fakes["nas"].Dir, "wg-lab.psk.pve1")) {
		t.Error("a key file stayed after the change was confirmed")
	}
}

// tampering is a node whose write reports a config that isn't the one it
// was sent.
type tampering struct{ runner.Runner }

func (r tampering) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	out, err := r.Runner.Run(ctx, argv, stdin)
	return []byte(strings.Replace(string(out), "|PersistentKeepalive = 25", "|PersistentKeepalive = 26", 1)), err
}

// TestMismatchLeavesTheTimer: (e) a config that comes back different from
// what was sent isn't confirmed, so the node's timer undoes it. The error
// said only to check the file by hand.
func TestMismatchLeavesTheTimer(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.reach("pve1")
	l.apply(labNet, Options{})
	before := l.conf("pve1", "wg-lab")
	changed := base + "  lab: {members: [pve1, nas], keepalive: 25}\n"
	// tampered plans and applies with pve1's write reporting another
	// config than it was sent.
	tampered := func(opts Options) error {
		s := l.session(changed)
		s.newRunner = func(n *config.Node) (runner.Runner, error) {
			if n.Name == "pve1" {
				return tampering{l.fakes[n.Name].Runner()}, nil
			}
			return l.fakes[n.Name].Runner(), nil
		}
		p, err := s.Plan(ctx, opts)
		if err != nil || len(p.Problems) > 0 {
			t.Fatalf("plan: %v %v", err, p.Problems)
		}
		return s.Apply(ctx, p, func(string, ...any) {})
	}
	err := tampered(Options{})
	if err == nil || !strings.Contains(err.Error(), "wg-lab on pve1 doesn't match what was sent, so wglink didn't confirm the change, and pve1 undoes it within 1m0s; check the file by hand if it happens again") {
		t.Fatalf("apply = %v", err)
	}
	if !l.fakes["pve1"].Timer("wg-lab") {
		t.Fatal("no timer left")
	}
	l.fakes["pve1"].FireRevert("wg-lab")
	if l.conf("pve1", "wg-lab") != before {
		t.Error("the timer didn't put the config back")
	}

	// Without a timer nothing undoes it.
	err = tampered(Options{NoRevert: true})
	if err == nil || !strings.Contains(err.Error(), "wg-lab on pve1 doesn't match what was sent; check the file by hand") || strings.Contains(err.Error(), "undoes") {
		t.Fatalf("apply without a timer = %v", err)
	}
}
