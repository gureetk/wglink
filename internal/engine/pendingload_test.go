package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/state"
	"github.com/gureetk/wglink/internal/wgconf"
)

// F-03 of the final check: a change that waits for its confirmation is
// settled with a live write only if the node noted its config as loaded.
// An apply that is cut off, by a kill -9 or a power cut, after the new
// config is in place and before it is loaded leaves the interface on the
// config from before. Before, the next plan settled that change with a
// live write too, which loads no address or MTU: the interface kept the
// old ones, and every later plan said it was up to date.

const (
	// nasFirstMTU is nasFirst with an MTU, which takes a restart to load.
	nasFirstMTU = base + "  lab: {members: [nas, pve1], mtu: 1380}\n"
	// nasFirstMTU25 is nasFirstMTU with a keepalive: a live change from it.
	nasFirstMTU25 = base + "  lab: {members: [nas, pve1], mtu: 1380, keepalive: 25}\n"
	// notLoadedReason is the reason a plan gives for the restart.
	notLoadedReason = "pve1 doesn't record that config as loaded, as when an apply is cut off between putting it in place and loading it"
)

// killedApply applies yaml with pve1's write killed at point (KillAt): the
// apply fails with pve1's timer set and the new config in place there.
func (l *lab) killedApply(yaml, point string) {
	l.t.Helper()
	f := l.fakes["pve1"]
	f.KillAt(point)
	err := l.applyErr(yaml, Options{})
	if _, left := os.Stat(filepath.Join(f.Stub, "kill-at")); left == nil {
		os.Remove(filepath.Join(f.Stub, "kill-at"))
		l.t.Fatalf("the write on pve1 never got to %s: apply = %v", point, err)
	}
	if err == nil || !strings.Contains(err.Error(), "writing wg-lab on pve1: ") || !strings.Contains(err.Error(), "pve1 had set its timer by then") {
		l.t.Fatalf("apply with pve1's write killed at %s = %v", point, err)
	}
	if !f.Timer("wg-lab") {
		l.t.Fatal("no timer on pve1 after its write was killed")
	}
}

// settled checks that pve1's change is settled with config yaml: the plan
// is up to date, nothing warns, no timer is set and nothing of the change
// is left on pve1, and the state file records the config that is there.
func (l *lab) settled(yaml string) {
	l.t.Helper()
	f := l.fakes["pve1"]
	if _, p := l.plan(yaml, Options{}); !p.Empty() || len(p.Warnings) > 0 || len(p.Problems) > 0 {
		l.t.Errorf("plan after the settle:\n%s\nwarnings %q, problems %q", render(p), p.Warnings, p.Problems)
	}
	if f.Timer("wg-lab") {
		l.t.Error("a timer is still set on pve1")
	}
	for _, name := range []string{".wg-lab.pending", ".wg-lab.rearming", ".wg-lab.confirming", ".wg-lab.reverting", ".wg-lab.revert", "wg-lab.conf.revert"} {
		if exists(filepath.Join(f.Dir, name)) {
			l.t.Errorf("%s is left on pve1", name)
		}
	}
	st, err := state.Load(l.dir)
	if err != nil {
		l.t.Fatal(err)
	}
	if got := st.Networks["lab"].Members["pve1"].Applied; got != wgconf.Hash([]byte(l.conf("pve1", "wg-lab"))) {
		l.t.Error("the state file doesn't record the config on pve1 as applied")
	}
}

// TestSettleACutOffRestart is the final check's s16: an apply that adds an
// MTU is killed on pve1 between putting the config in place and the
// restart. The next apply, inside the minute, restarts the interface.
func TestSettleACutOffRestart(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.reach("pve1")
	l.apply(nasFirst, Options{})
	f := l.fakes["pve1"]
	l.killedApply(nasFirstMTU, "restart")
	if strings.Contains(f.Link("wg-lab"), "MTU") || !strings.Contains(l.conf("pve1", "wg-lab"), "MTU = 1380") {
		t.Fatalf("setup: the link has %q", f.Link("wg-lab"))
	}

	_, p := l.plan(nasFirstMTU, Options{})
	m := members(p, "lab")["pve1"]
	if m.Action != Restart || reasons(m) != "settle a change that wasn't confirmed; "+notLoadedReason || m.Drift {
		t.Errorf("plan: action %v, reasons %q, drift %v\n%s", m.Action, reasons(m), m.Drift, render(p))
	}
	if !strings.Contains(render(p), "0 to create, 0 to change live, 1 to restart, 0 to remove.") {
		t.Errorf("plan:\n%s", render(p))
	}
	logged := len(f.Log())
	l.apply(nasFirstMTU, Options{})
	did := f.Log()[logged:]
	if !strings.Contains(did, "systemctl restart wg-quick@wg-lab.service") || strings.Contains(did, "syncconf") {
		t.Errorf("the settle should restart wg-lab:\n%s", did)
	}
	if !strings.Contains(f.Link("wg-lab"), "MTU = 1380") {
		t.Errorf("after the settle the link has %q, want the new MTU", f.Link("wg-lab"))
	}
	l.settled(nasFirstMTU)
}

// TestSettleWhatWasLoaded: the other ways a write with a timer ends early,
// and what the next plan makes of each.
func TestSettleWhatWasLoaded(t *testing.T) {
	t.Run("killed after the restart", func(t *testing.T) {
		// The interface runs the new config, but the write was killed
		// before it noted that: one restart more than needed.
		l := newLab(t, "pve1", "nas", "pi")
		l.reach("pve1")
		l.apply(nasFirst, Options{})
		f := l.fakes["pve1"]
		l.killedApply(nasFirstMTU, "restarted")
		if !strings.Contains(f.Link("wg-lab"), "MTU = 1380") {
			t.Fatalf("setup: the link has %q", f.Link("wg-lab"))
		}
		_, p := l.plan(nasFirstMTU, Options{})
		if m := members(p, "lab")["pve1"]; m.Action != Restart || reasons(m) != "settle a change that wasn't confirmed; "+notLoadedReason {
			t.Errorf("plan: action %v, reasons %q", m.Action, reasons(m))
		}
		l.apply(nasFirstMTU, Options{})
		l.settled(nasFirstMTU)
	})

	t.Run("live change killed before its load", func(t *testing.T) {
		// A keepalive is loaded live, and so is the settle: the config
		// before differs from it in nothing else.
		l := newLab(t, "pve1", "nas", "pi")
		l.reach("pve1")
		l.apply(nasFirst, Options{})
		f := l.fakes["pve1"]
		l.killedApply(nasFirst25, "syncconf")
		_, p := l.plan(nasFirst25, Options{})
		if m := members(p, "lab")["pve1"]; m.Action != Live || reasons(m) != "settle a change that wasn't confirmed" {
			t.Errorf("plan: action %v, reasons %q", m.Action, reasons(m))
		}
		logged := len(f.Log())
		l.apply(nasFirst25, Options{})
		if did := f.Log()[logged:]; !strings.Contains(did, "wg syncconf wg-lab") || strings.Contains(did, "systemctl restart") {
			t.Errorf("the settle should load wg-lab live:\n%s", did)
		}
		if !strings.Contains(f.Log(), "wg syncconf") {
			t.Error("no live load")
		}
		l.settled(nasFirst25)
	})

	t.Run("loaded, confirmation lost", func(t *testing.T) {
		// What a live settle was for: the node loaded the change and the
		// confirmation never came. Unchanged.
		l := newLab(t, "pve1", "nas", "pi")
		l.apply(nasFirst, Options{})
		l.lose("pve1")
		if err := l.applyErr(nasFirstMTU, Options{}); err == nil || !strings.Contains(err.Error(), "couldn't confirm the change to wg-lab on pve1") {
			t.Fatalf("apply = %v", err)
		}
		l.reach("pve1")
		_, p := l.plan(nasFirstMTU, Options{})
		if m := members(p, "lab")["pve1"]; m.Action != Live || reasons(m) != "settle a change that wasn't confirmed" {
			t.Errorf("plan: action %v, reasons %q", m.Action, reasons(m))
		}
		// With a further change that takes a restart, it is a restart, as
		// before.
		const mtu1300 = base + "  lab: {members: [nas, pve1], mtu: 1300}\n"
		if _, p := l.plan(mtu1300, Options{}); members(p, "lab")["pve1"].Action != Restart || reasons(members(p, "lab")["pve1"]) != "settle a change that wasn't confirmed; mtu 1380 -> 1300" {
			t.Errorf("plan with another MTU: action %v, reasons %q", members(p, "lab")["pve1"].Action, reasons(members(p, "lab")["pve1"]))
		}
		l.apply(nasFirstMTU, Options{})
		l.settled(nasFirstMTU)
	})

	t.Run("not loaded, with a further live change", func(t *testing.T) {
		// The inventory changed again since, in what a live load takes:
		// the interface still needs the MTU, so it is a restart.
		l := newLab(t, "pve1", "nas", "pi")
		l.reach("pve1")
		l.apply(nasFirst, Options{})
		f := l.fakes["pve1"]
		l.killedApply(nasFirstMTU, "restart")
		_, p := l.plan(nasFirstMTU25, Options{})
		if m := members(p, "lab")["pve1"]; m.Action != Restart || reasons(m) != "settle a change that wasn't confirmed; "+notLoadedReason+"; peer nas: keepalive 0 -> 25" {
			t.Errorf("plan: action %v, reasons %q", m.Action, reasons(m))
		}
		l.apply(nasFirstMTU25, Options{})
		if !strings.Contains(f.Link("wg-lab"), "MTU = 1380") {
			t.Errorf("after the settle the link has %q", f.Link("wg-lab"))
		}
		l.settled(nasFirstMTU25)
	})

	t.Run("pending file from an older wglink", func(t *testing.T) {
		// An older wglink's pending file lists peers and nothing else, so
		// it says nothing of a load either way: a restart.
		l := newLab(t, "pve1", "nas", "pi")
		l.apply(nasFirst, Options{})
		f := l.fakes["pve1"]
		l.lose("pve1")
		if err := l.applyErr(nasFirstMTU, Options{}); err == nil {
			t.Fatal("apply without a confirmation succeeded")
		}
		f.WriteFile(".wg-lab.pending", "\n")
		l.reach("pve1")
		_, p := l.plan(nasFirstMTU, Options{})
		if m := members(p, "lab")["pve1"]; m.Action != Restart || reasons(m) != "settle a change that wasn't confirmed; "+notLoadedReason {
			t.Errorf("plan: action %v, reasons %q", m.Action, reasons(m))
		}
		logged := len(f.Log())
		l.apply(nasFirstMTU, Options{})
		if did := f.Log()[logged:]; !strings.Contains(did, "systemctl restart wg-quick@wg-lab.service") {
			t.Errorf("the settle should restart wg-lab:\n%s", did)
		}
		l.settled(nasFirstMTU)
	})

	t.Run("interface down", func(t *testing.T) {
		// A change whose interface is down is started, loaded or not.
		l := newLab(t, "pve1", "nas", "pi")
		l.reach("pve1")
		l.apply(nasFirst, Options{})
		f := l.fakes["pve1"]
		l.killedApply(nasFirstMTU, "restart")
		f.SetDown("wg-lab")
		_, p := l.plan(nasFirstMTU, Options{})
		if m := members(p, "lab")["pve1"]; m.Action != Start || reasons(m) != "settle a change that wasn't confirmed; interface is down" {
			t.Errorf("plan: action %v, reasons %q", m.Action, reasons(m))
		}
		l.apply(nasFirstMTU, Options{})
		if !f.Up("wg-lab") || !strings.Contains(f.Link("wg-lab"), "MTU = 1380") {
			t.Errorf("after the settle the link has %q", f.Link("wg-lab"))
		}
		l.settled(nasFirstMTU)
	})

	t.Run("timer ran out before the apply", func(t *testing.T) {
		// The timer runs out between the plan and its apply and puts the
		// confirmed config back. Before, the plan was a live write, which
		// the node refused (CF-06): it carries the config it was planned
		// over. A restart is right over any config, and loads all of it.
		l := newLab(t, "pve1", "nas", "pi")
		l.reach("pve1")
		l.apply(nasFirst, Options{})
		confirmed := l.conf("pve1", "wg-lab")
		f := l.fakes["pve1"]
		l.killedApply(nasFirstMTU, "restart")
		s, p := l.plan(nasFirstMTU, Options{})
		if m := members(p, "lab")["pve1"]; m.Action != Restart {
			t.Errorf("plan: action %v, reasons %q", m.Action, reasons(m))
		}
		f.FireRevert("wg-lab")
		if l.conf("pve1", "wg-lab") != confirmed {
			t.Fatal("the timer didn't put the confirmed config back")
		}
		if err := s.Apply(ctx, p, func(string, ...any) {}); err != nil {
			t.Errorf("apply after the timer ran out = %v", err)
		}
		if !strings.Contains(f.Link("wg-lab"), "MTU = 1380") {
			t.Errorf("after the apply the link has %q", f.Link("wg-lab"))
		}
		l.settled(nasFirstMTU)
	})

	t.Run("timer's script at work", func(t *testing.T) {
		// The CF-06 case stays as it was: while the timer's script undoes
		// the change, the node refuses any write, and the plan after it
		// is the change from the config it put back.
		l := newLab(t, "pve1", "nas", "pi")
		l.reach("pve1")
		l.apply(nasFirst, Options{})
		f := l.fakes["pve1"]
		l.killedApply(nasFirstMTU, "restart")
		hold := f.HoldRevertScript("wg-lab")
		script := f.StartRevert("wg-lab")
		// What systemd says of the script's service while it runs.
		f.WriteStub("state.wglink-revert-wg-lab.service", "active")
		hold.Reached()
		err := l.applyErr(nasFirstMTU, Options{})
		hold.Release()
		os.Remove(filepath.Join(f.Stub, "state.wglink-revert-wg-lab.service"))
		if out, err := script.Wait(); err != nil {
			t.Fatalf("the timer's script: %v\n%s", err, out)
		}
		if err == nil || !strings.Contains(err.Error(), "this node is undoing an earlier change to wg-lab that wasn't confirmed, so wglink changed nothing; plan again in a moment") {
			t.Errorf("apply while the timer's script was at work = %v", err)
		}
		if _, p := l.plan(nasFirstMTU, Options{}); members(p, "lab")["pve1"].Action != Restart || reasons(members(p, "lab")["pve1"]) != "mtu auto -> 1380" {
			t.Errorf("the next plan: %v, %q", members(p, "lab")["pve1"].Action, reasons(members(p, "lab")["pve1"]))
		}
		l.apply(nasFirstMTU, Options{})
		if !strings.Contains(f.Link("wg-lab"), "MTU = 1380") {
			t.Errorf("after the apply the link has %q", f.Link("wg-lab"))
		}
		l.settled(nasFirstMTU)
	})
}

// TestNotLoadedWithoutATimer: a node without a timer, where the state file
// alone tells a config that was put in place and never loaded (RA-8), is
// as it was.
func TestNotLoadedWithoutATimer(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(nasFirst, Options{})
	f := l.fakes["pve1"]
	f.KillAt("restart")
	if err := l.applyErr(nasFirstMTU, Options{}); err == nil {
		t.Fatal("the apply with pve1's write killed succeeded")
	}
	if exists(filepath.Join(f.Dir, ".wg-lab.pending")) || f.Timer("wg-lab") {
		t.Fatal("a write without a timer left a pending change")
	}
	_, p := l.plan(nasFirstMTU, Options{})
	if m := members(p, "lab")["pve1"]; m.Action != Restart || !strings.HasPrefix(reasons(m), "load the config that is there: the state file doesn't record it as loaded") {
		t.Errorf("plan: action %v, reasons %q", m.Action, reasons(m))
	}
	l.apply(nasFirstMTU, Options{})
	if !strings.Contains(f.Link("wg-lab"), "MTU = 1380") {
		t.Errorf("the link has %q", f.Link("wg-lab"))
	}
	l.settled(nasFirstMTU)
}
