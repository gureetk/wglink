package node

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/wgconf"
)

// CF-05: what the revert timer needs to put a node back must survive until
// the change is confirmed, and a change that waits must show.

// withPort is rendered(false) listening on another port, which takes a
// restart to load.
func withPort(port string) []byte {
	return bytes.Replace(rendered(false), []byte("51820"), []byte(port), 1)
}

// portOf reads the listen port out of a config file on a fake.
func portOf(e *env, name string) string {
	for _, line := range strings.Split(readFile(e.Dir, name), "\n") {
		if port, ok := strings.CutPrefix(line, "ListenPort = "); ok {
			return port
		}
	}
	return ""
}

// confirmedAt is a fake node with wg-lab up on the given port, written
// without a timer, so nothing waits.
func confirmedAt(t *testing.T, shell []string, port string) *env {
	t.Helper()
	nodetest.NeedStubs(t, shell)
	e := setup(t, shell, "systemd")
	e.n.EnsureKey(ctx, "wg-lab")
	if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort(port)}); err != nil {
		t.Fatal(err)
	}
	return e
}

// change writes wg-lab on the given port with a revert timer.
func change(t *testing.T, e *env, port string) {
	t.Helper()
	if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort(port), Revert: time.Minute}); err != nil {
		t.Fatal(err)
	}
}

func pendingOf(t *testing.T, e *env) Pending {
	t.Helper()
	f, err := e.n.Probe(ctx, []string{"wg-lab"})
	if err != nil {
		t.Fatal(err)
	}
	return f.Ifaces["wg-lab"].Pending
}

// leftovers lists what is in the fake's directory besides the config, its
// .prev and the key.
func leftovers(e *env) []string {
	var out []string
	entries, _ := os.ReadDir(e.Dir)
	for _, en := range entries {
		switch en.Name() {
		case "wg-lab.conf", "wg-lab.conf.prev", "wg-lab.key":
		default:
			out = append(out, en.Name())
		}
	}
	return out
}

// TestProbeReportsAPendingChange: (a) the probe says when a change waits
// for its confirmation, and whether a timer is left to undo it.
func TestProbeReportsAPendingChange(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			if got := pendingOf(t, e); got != NotPending {
				t.Errorf("after a write without a timer: %v", got)
			}
			change(t, e, "51821")
			if got := pendingOf(t, e); got != PendingArmed {
				t.Errorf("with the timer running: %v, want armed", got)
			}
			if err := e.n.Confirm(ctx, "wg-lab"); err != nil {
				t.Fatal(err)
			}
			if got := pendingOf(t, e); got != NotPending {
				t.Errorf("after the confirmation: %v", got)
			}

			change(t, e, "51822")
			e.FireRevert("wg-lab")
			if got := pendingOf(t, e); got != NotPending {
				t.Errorf("after the timer undid it: %v", got)
			}

			// The timer has run out and its script is at work: no timer
			// any more, but the change is still being undone.
			change(t, e, "51823")
			script := e.ExpireRevert("wg-lab")
			e.WriteStub("job."+revertUnit, "7\n")
			if got := pendingOf(t, e); got != PendingArmed {
				t.Errorf("with the timer's service queued: %v, want armed", got)
			}
			os.Remove(filepath.Join(e.Stub, "job."+revertUnit))
			hold := e.Hold("restart")
			script.Start()
			hold.Reached()
			e.WriteStub("state."+revertUnit, "active\n")
			if got := pendingOf(t, e); got != PendingArmed {
				t.Errorf("while the timer's script runs: %v, want armed", got)
			}
			os.Remove(filepath.Join(e.Stub, "state."+revertUnit))
			hold.Release()
			if out, err := script.Wait(); err != nil {
				t.Fatalf("the timer's script: %v\n%s", err, out)
			}

			// A reboot takes the timer away and leaves the change.
			change(t, e, "51824")
			e.LoseTimer("wg-lab")
			if got := pendingOf(t, e); got != PendingStale {
				t.Errorf("with the timer lost: %v, want stale", got)
			}
			// A write that was killed while it held the pending file.
			if err := os.Rename(filepath.Join(e.Dir, ".wg-lab.pending"), filepath.Join(e.Dir, ".wg-lab.rearming")); err != nil {
				t.Fatal(err)
			}
			if got := pendingOf(t, e); got != PendingStale {
				t.Errorf("with the pending file held by a write that died: %v, want stale", got)
			}
		})
	}
}

// TestRearmKeepsTheConfirmedConfig: (b) a second change, while the first
// one still waits, keeps the first one's backup: the timer puts back the
// last config that was confirmed, not an unconfirmed one. And .prev is the
// config before the last confirmed change, which no unconfirmed write
// replaces.
func TestRearmKeepsTheConfirmedConfig(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name+"/the timer runs out", func(t *testing.T) {
			e := confirmedAt(t, shell, "51819")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51820")}); err != nil {
				t.Fatal(err)
			}
			confirmed := readFile(e.Dir, "wg-lab.conf")
			change(t, e, "51821")
			change(t, e, "51822")
			if got := portOf(e, "wg-lab.conf.revert"); got != "51820" {
				t.Errorf("the backup holds port %s, want the confirmed 51820", got)
			}
			if got := portOf(e, "wg-lab.conf.prev"); got != "51819" {
				t.Errorf(".prev holds port %s while changes wait, want 51819", got)
			}
			if !e.Timer("wg-lab") || pendingOf(t, e) != PendingArmed {
				t.Error("the second change has no timer")
			}
			e.FireRevert("wg-lab")
			if got := readFile(e.Dir, "wg-lab.conf"); got != confirmed {
				t.Errorf("after the timer, port %s is in place, want the confirmed config", portOf(e, "wg-lab.conf"))
			}
			if got := portOf(e, "wg-lab.conf.prev"); got != "51819" {
				t.Errorf(".prev holds port %s after the timer, want 51819", got)
			}
			if left := leftovers(e); len(left) > 0 {
				t.Errorf("left behind: %v", left)
			}
		})
		t.Run(name+"/confirmed", func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			change(t, e, "51821")
			change(t, e, "51822")
			if err := e.n.Confirm(ctx, "wg-lab"); err != nil {
				t.Fatal(err)
			}
			if got := portOf(e, "wg-lab.conf"); got != "51822" {
				t.Errorf("port %s in place", got)
			}
			if got := portOf(e, "wg-lab.conf.prev"); got != "51820" {
				t.Errorf(".prev holds port %s, want 51820, the last confirmed one", got)
			}
			if left := leftovers(e); len(left) > 0 {
				t.Errorf("left behind: %v", left)
			}
		})
		// A write that was killed while it held the pending file left it
		// as .rearming. The next write takes it for what it is.
		t.Run(name+"/after a write that died", func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			change(t, e, "51821")
			e.LoseTimer("wg-lab")
			if err := os.Rename(filepath.Join(e.Dir, ".wg-lab.pending"), filepath.Join(e.Dir, ".wg-lab.rearming")); err != nil {
				t.Fatal(err)
			}
			change(t, e, "51822")
			if got := portOf(e, "wg-lab.conf.revert"); got != "51820" {
				t.Errorf("the backup holds port %s, want the confirmed 51820", got)
			}
			e.FireRevert("wg-lab")
			if got := portOf(e, "wg-lab.conf"); got != "51820" {
				t.Errorf("after the timer, port %s", got)
			}
		})
	}
}

// TestRearmAfterAFailedLoad: (b) without any lost connection. A change
// that doesn't load leaves its timer running, and Write says so with an
// ArmedError. Trying again inside the window keeps the last good config as
// the one the timer puts back.
func TestRearmAfterAFailedLoad(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			good := readFile(e.Dir, "wg-lab.conf")
			e.WriteStub("refuse-start", "")
			for try := 1; try <= 2; try++ {
				_, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51821"), Mode: wgconf.Restart, Revert: time.Minute})
				var armed *ArmedError
				if err == nil || !errors.As(err, &armed) || !strings.Contains(err.Error(), "failed to start") {
					t.Fatalf("try %d: %v, want an ArmedError about the start", try, err)
				}
				if !e.Timer("wg-lab") {
					t.Fatalf("try %d left no timer", try)
				}
				if got := portOf(e, "wg-lab.conf.revert"); got != "51820" {
					t.Errorf("try %d: the backup holds port %s, want the good 51820", try, got)
				}
			}
			os.Remove(filepath.Join(e.Stub, "refuse-start"))
			e.FireRevert("wg-lab")
			if got := readFile(e.Dir, "wg-lab.conf"); got != good {
				t.Errorf("after the timer, port %s is in place, want the last good config", portOf(e, "wg-lab.conf"))
			}
			if !e.Up("wg-lab") || !e.Active("wg-lab") {
				t.Error("the timer didn't bring wg-lab back up")
			}

			// A write that fails before its timer is set is no ArmedError.
			e.WriteFile("wg-lab.key", "damaged\n")
			_, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51822"), Revert: time.Minute})
			var armed *ArmedError
			if err == nil || errors.As(err, &armed) {
				t.Errorf("a write that changed nothing: %v (ArmedError: %v)", err, errors.As(err, &armed))
			}
		})
	}
}

// TestRevertPutsTheUnitBack: (c) the timer puts the interface and its unit
// back as they were: an interface that was down is down again, and a unit
// that wasn't enabled isn't afterwards. Before, the script always
// restarted the unit, and write.sh's "enable" stayed.
func TestRevertPutsTheUnitBack(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		for _, c := range []struct {
			name        string
			before      []string // systemctl, after a first write left it up and enabled
			up, enabled bool
		}{
			{"up and enabled", nil, true, true},
			{"stopped and disabled", []string{"disable", "--now", "wg-quick@wg-lab.service"}, false, false},
			{"stopped", []string{"stop", "wg-quick@wg-lab.service"}, false, true},
			{"up, not enabled", []string{"disable", "wg-quick@wg-lab.service"}, true, false},
		} {
			t.Run(name+"/"+c.name, func(t *testing.T) {
				e := confirmedAt(t, shell, "51820")
				old := readFile(e.Dir, "wg-lab.conf")
				if c.before != nil {
					e.Systemctl(c.before...)
				}
				if e.Up("wg-lab") != c.up || e.Enabled("wg-lab") != c.enabled {
					t.Fatalf("before the change: up %v, enabled %v", e.Up("wg-lab"), e.Enabled("wg-lab"))
				}
				change(t, e, "51821")
				if !e.Up("wg-lab") || !e.Enabled("wg-lab") {
					t.Fatalf("the change left wg-lab up %v, enabled %v", e.Up("wg-lab"), e.Enabled("wg-lab"))
				}
				e.FireRevert("wg-lab")
				if got := readFile(e.Dir, "wg-lab.conf"); got != old {
					t.Errorf("after the timer, port %s is in place", portOf(e, "wg-lab.conf"))
				}
				if e.Up("wg-lab") != c.up || e.Active("wg-lab") != c.up {
					t.Errorf("after the timer wg-lab is up %v, its unit active %v; before the change it was up %v\n%s", e.Up("wg-lab"), e.Active("wg-lab"), c.up, e.Log())
				}
				if e.Enabled("wg-lab") != c.enabled {
					t.Errorf("after the timer the unit is enabled %v; before the change %v\n%s", e.Enabled("wg-lab"), c.enabled, e.Log())
				}
				if left := leftovers(e); len(left) > 0 {
					t.Errorf("left behind: %v", left)
				}
			})
		}
		// The state to go back to is the one before the first unconfirmed
		// change, also when a second one finds the interface up.
		t.Run(name+"/stopped, two changes", func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			e.Systemctl("disable", "--now", "wg-quick@wg-lab.service")
			change(t, e, "51821")
			change(t, e, "51822")
			e.FireRevert("wg-lab")
			if e.Up("wg-lab") || e.Active("wg-lab") || e.Enabled("wg-lab") || portOf(e, "wg-lab.conf") != "51820" {
				t.Errorf("after the timer: up %v, active %v, enabled %v, port %s; want it stopped and disabled on 51820", e.Up("wg-lab"), e.Active("wg-lab"), e.Enabled("wg-lab"), portOf(e, "wg-lab.conf"))
			}
		})
	}
}

// TestRevertWithoutItsBackup: a timer's script that finds its backup gone
// has nothing to put back, and changes nothing. That matters for an
// interface that was down before the change, which the change started: the
// script stops it first, and without a backup would then leave the new
// config in place with the interface down.
func TestRevertWithoutItsBackup(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			e.Systemctl("stop", "wg-quick@wg-lab.service")
			change(t, e, "51821")
			if !e.Up("wg-lab") {
				t.Fatal("the change didn't start wg-lab")
			}
			os.Remove(filepath.Join(e.Dir, "wg-lab.conf.revert"))
			logged := len(e.Log())
			if out, err := e.StartRevert("wg-lab").Wait(); err == nil {
				t.Errorf("the timer's script ended well without its backup:\n%s", out)
			}
			if did := e.Log()[logged:]; !e.Up("wg-lab") || !e.Active("wg-lab") || portOf(e, "wg-lab.conf") != "51821" || did != "" {
				t.Errorf("without its backup the timer's script changed the node: up %v, active %v, port %s; it ran:\n%s",
					e.Up("wg-lab"), e.Active("wg-lab"), portOf(e, "wg-lab.conf"), did)
			}
		})
	}
}

// TestRevertPutsTheDropInBack: a hub's drop-in goes back to what it was
// before the first unconfirmed change, whichever of the changes touched it.
func TestRevertPutsTheDropInBack(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			// The first change leaves the drop-in alone; the second makes
			// the node a hub.
			change(t, e, "51821")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: renderedHub(false), Revert: time.Minute}); err != nil {
				t.Fatal(err)
			}
			if e.DropIn("wg-lab") == "" {
				t.Fatal("a hub without its drop-in")
			}
			e.FireRevert("wg-lab")
			if got := e.DropIn("wg-lab"); got != "" {
				t.Errorf("the drop-in stayed after the timer:\n%s", got)
			}

			// And the other way round: a hub, changed twice, the second
			// time into something else.
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: renderedHub(false)}); err != nil {
				t.Fatal(err)
			}
			hub := e.DropIn("wg-lab")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: renderedHub(true), Revert: time.Minute}); err != nil {
				t.Fatal(err)
			}
			change(t, e, "51823")
			if e.DropIn("wg-lab") != "" {
				t.Fatal("a drop-in for an interface that is no hub")
			}
			e.FireRevert("wg-lab")
			if got := e.DropIn("wg-lab"); got != hub {
				t.Errorf("the drop-in after the timer:\n%s\nwant:\n%s", got, hub)
			}
			if e.Forwarding("wg-lab", "ipv4") != "1" {
				t.Error("the hub doesn't forward after the timer")
			}
		})
	}
}

// TestPSKFilesWaitForTheConfirmation: (d) preshared key files the new
// config stops using stay until the change is confirmed, since the config
// the timer puts back uses them. Without a timer they go at once.
func TestPSKFilesWaitForTheConfirmation(t *testing.T) {
	const psk = "pskpskpskpskpskpskpskpskpskpskpskpskpskpsk0="
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			e := setup(t, shell, "systemd")
			e.n.EnsureKey(ctx, "wg-lab")
			file := filepath.Join(e.Dir, "wg-lab.psk.nas")
			has := func() bool { _, err := os.Stat(file); return err == nil }
			with := func(revert time.Duration, psk bool) {
				t.Helper()
				if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(psk), Revert: revert}); err != nil {
					t.Fatal(err)
				}
			}
			store := func() {
				t.Helper()
				if err := e.n.SetPSKs(ctx, "wg-lab", map[string]string{"nas": psk}); err != nil {
					t.Fatal(err)
				}
			}
			store()
			with(0, true)

			// Not confirmed: the file is still there when the old config
			// comes back.
			with(time.Minute, false)
			if !has() {
				t.Fatal("the key file went before the change was confirmed")
			}
			e.FireRevert("wg-lab")
			if !has() || !strings.Contains(readFile(e.Dir, "wg-lab.conf"), "PresharedKey = "+psk) {
				t.Errorf("after the timer: key file there %v, config:\n%s", has(), hidePrivate(readFile(e.Dir, "wg-lab.conf")))
			}

			// Two changes in a row, the second using the key again: the
			// file stays when that one is confirmed.
			with(time.Minute, false)
			with(time.Minute, true)
			if err := e.n.Confirm(ctx, "wg-lab"); err != nil {
				t.Fatal(err)
			}
			if !has() {
				t.Error("a key file the confirmed config uses was deleted")
			}

			// Confirmed: the file goes then.
			with(time.Minute, false)
			if !has() {
				t.Fatal("the key file went before the change was confirmed")
			}
			if err := e.n.Confirm(ctx, "wg-lab"); err != nil {
				t.Fatal(err)
			}
			if has() {
				t.Error("the key file stayed after the confirmation")
			}

			// Without a timer: at once, as before.
			store()
			with(0, true)
			with(0, false)
			if has() {
				t.Error("the key file stayed after a write without a timer")
			}

			// A write without a timer settles a waiting change, and its
			// own unused files go.
			store()
			with(0, true)
			with(time.Minute, false)
			with(0, false)
			if has() {
				t.Error("the key file stayed after a write without a timer settled the change")
			}
		})
	}
}

// TestWriteWithoutATimerSettles: a write without a timer, while a change
// waits, takes that change's timer away and settles it: nothing waits
// afterwards, and .prev is the last confirmed config. Before, the old
// timer stayed and later put its backup over this write.
func TestWriteWithoutATimerSettles(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			change(t, e, "51821")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51822")}); err != nil {
				t.Fatal(err)
			}
			if e.Timer("wg-lab") {
				t.Error("the earlier change's timer is still running")
			}
			if got := pendingOf(t, e); got != NotPending {
				t.Errorf("pending after a write without a timer: %v", got)
			}
			if got := portOf(e, "wg-lab.conf"); got != "51822" {
				t.Errorf("port %s in place", got)
			}
			if got := portOf(e, "wg-lab.conf.prev"); got != "51820" {
				t.Errorf(".prev holds port %s, want 51820, the last confirmed one", got)
			}
			if left := leftovers(e); len(left) > 0 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}

// TestWhileTheTimerUndoes: a write and a removal that arrive while the
// timer's script is undoing a change, or is about to, stop before they
// change anything. Before, they ran across it.
func TestWhileTheTimerUndoes(t *testing.T) {
	calls := map[string]func(e *env) error{
		"write": func(e *env) error {
			_, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51822"), Revert: time.Minute})
			return err
		},
		"write without a timer": func(e *env) error {
			_, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51822")})
			return err
		},
		"remove": func(e *env) error { _, err := e.n.Remove(ctx, "wg-lab"); return err },
	}
	for name, shell := range nodetest.Shells(t) {
		for what, call := range calls {
			t.Run(name+"/"+what+"/queued", func(t *testing.T) {
				e := confirmedAt(t, shell, "51820")
				change(t, e, "51821")
				script := e.ExpireRevert("wg-lab")
				e.WriteStub("job."+revertUnit, "7\n")
				before := nodeState(t, e)
				err := call(e)
				if err == nil || !strings.Contains(err.Error(), "is undoing an earlier change to wg-lab") {
					t.Errorf("%s with the timer's service queued: %v", what, err)
				}
				if after := nodeState(t, e); after != before {
					t.Errorf("%s changed the node:\nbefore:\n%s\nafter:\n%s", what, before, after)
				}
				os.Remove(filepath.Join(e.Stub, "job."+revertUnit))
				if out, err := script.Start().Wait(); err != nil {
					t.Fatalf("the timer's script: %v\n%s", err, out)
				}
				if got := portOf(e, "wg-lab.conf"); got != "51820" || !e.Up("wg-lab") {
					t.Errorf("after the timer: port %s, up %v", got, e.Up("wg-lab"))
				}
			})
			// The script has renamed the pending file and is at work.
			t.Run(name+"/"+what+"/running", func(t *testing.T) {
				e := confirmedAt(t, shell, "51820")
				change(t, e, "51821")
				hold := e.Hold("restart")
				script := e.StartRevert("wg-lab")
				hold.Reached()
				e.WriteStub("state."+revertUnit, "active\n")
				before := nodeState(t, e)
				// A call that doesn't stop gets to a restart of its own
				// and waits at the same hold; it is let go and reported.
				done := make(chan error, 1)
				go func() { done <- call(e) }()
				var err error
				select {
				case err = <-done:
				case <-time.After(10 * time.Second):
					t.Errorf("%s went on while the timer's script runs", what)
					hold.Release()
					err = <-done
				}
				if err == nil || !strings.Contains(err.Error(), "is undoing an earlier change to wg-lab") {
					t.Errorf("%s while the timer's script runs: %v", what, err)
				}
				if after := nodeState(t, e); after != before {
					t.Errorf("%s changed the node:\nbefore:\n%s\nafter:\n%s", what, before, after)
				}
				os.Remove(filepath.Join(e.Stub, "state."+revertUnit))
				hold.Release()
				if out, err := script.Wait(); err != nil {
					t.Fatalf("the timer's script: %v\n%s", err, out)
				}
				if got := portOf(e, "wg-lab.conf"); got != "51820" || !e.Up("wg-lab") {
					t.Errorf("after the timer: port %s, up %v", got, e.Up("wg-lab"))
				}
			})
		}
	}
}

// TestScriptThatStartsUnseen: the timer's script acts only if it can rename
// the pending file, so a write and a removal rename it before they change
// anything. Here an instance of the script starts in the middle of each
// without systemd saying anything of it, and must do nothing.
func TestScriptThatStartsUnseen(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name+"/write", func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			change(t, e, "51821")
			script := e.ExpireRevert("wg-lab")
			// The write holds the pending file when it gets here.
			hold := e.Hold("reset-failed")
			done := make(chan error, 1)
			go func() {
				_, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51822"), Revert: time.Minute})
				done <- err
			}()
			hold.Reached()
			endsByItself(t, script.Start(), hold)
			if got := portOf(e, "wg-lab.conf"); got != "51821" {
				t.Errorf("the timer's script acted during the write: port %s is in place", got)
			}
			hold.Release()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if portOf(e, "wg-lab.conf") != "51822" || portOf(e, "wg-lab.conf.revert") != "51820" || !e.Timer("wg-lab") || pendingOf(t, e) != PendingArmed {
				t.Errorf("after the write: port %s, backup %s, timer %v", portOf(e, "wg-lab.conf"), portOf(e, "wg-lab.conf.revert"), e.Timer("wg-lab"))
			}
		})
		t.Run(name+"/remove", func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			change(t, e, "51821")
			script := e.ExpireRevert("wg-lab")
			hold := e.Hold("disable")
			done := make(chan error, 1)
			go func() {
				_, err := e.n.Remove(ctx, "wg-lab")
				done <- err
			}()
			hold.Reached()
			endsByItself(t, script.Start(), hold)
			if got := portOf(e, "wg-lab.conf"); got != "51821" {
				t.Errorf("the timer's script acted during the removal: port %s is in place", got)
			}
			hold.Release()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if left := snapshot(t, e.Dir); left != "" || e.Up("wg-lab") {
				t.Errorf("after the removal: up %v, files:\n%s", e.Up("wg-lab"), left)
			}
		})
	}
}

// endsByItself waits for the timer's script, which must end without doing
// anything. One that goes on to its own work can get to the test's hold
// and wait there; it is let go and reported.
func endsByItself(t *testing.T, script *nodetest.Revert, hold *nodetest.Hold) {
	t.Helper()
	var out []byte
	var err error
	done := make(chan struct{})
	go func() {
		out, err = script.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Error("the timer's script went on to its own work")
		hold.Release()
		<-done
	}
	if err != nil {
		t.Errorf("the timer's script: %v\n%s", err, out)
	}
}

// TestWriteAfterWhatWasCutOff: what a confirmation or the timer's script
// left when it was cut off doesn't count as a change that waits, and a
// pending file whose script is gone can't be waited for: the next write
// starts over, with a backup and a script of its own.
func TestWriteAfterWhatWasCutOff(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			e.WriteFile(".wg-lab.reverting", "")
			e.WriteFile(".wg-lab.confirming", "")
			change(t, e, "51821")
			if err := e.n.Confirm(ctx, "wg-lab"); err != nil {
				t.Fatal(err)
			}
			if left := leftovers(e); len(left) > 0 || pendingOf(t, e) != NotPending {
				t.Errorf("left behind: %v, pending %v", left, pendingOf(t, e))
			}

			change(t, e, "51822")
			e.LoseTimer("wg-lab")
			if err := os.Remove(filepath.Join(e.Dir, ".wg-lab.revert")); err != nil {
				t.Fatal(err)
			}
			change(t, e, "51823")
			if got := portOf(e, "wg-lab.conf.revert"); got != "51822" {
				t.Errorf("the backup holds port %s, want 51822: nothing could put an older one back", got)
			}
			e.FireRevert("wg-lab")
			if got := portOf(e, "wg-lab.conf"); got != "51822" || !e.Up("wg-lab") {
				t.Errorf("after the timer: port %s, up %v", got, e.Up("wg-lab"))
			}
			if left := leftovers(e); len(left) > 0 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}

// TestConfirmDeletesKeyFilesOnly: confirm.sh takes peer names from the
// pending file, and deletes nothing for a line that isn't one.
func TestConfirmDeletesKeyFilesOnly(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			if err := os.Mkdir(filepath.Join(e.Dir, "wg-lab.psk.x"), 0o700); err != nil {
				t.Fatal(err)
			}
			e.WriteFile("wg-lab.psk.x/y", "kept\n")
			e.WriteFile("other", "kept\n")
			change(t, e, "51821")
			e.WriteFile(".wg-lab.pending", "x/y\n../other\nNAS\n\n")
			if err := e.n.Confirm(ctx, "wg-lab"); err != nil {
				t.Fatal(err)
			}
			for _, f := range []string{"wg-lab.psk.x/y", "other"} {
				if readFile(e.Dir, f) != "kept\n" {
					t.Errorf("%s was deleted", f)
				}
			}
		})
	}
}

// nodeState is every file in the fake's directory with its content, and
// whether the interface is up and its unit active.
func nodeState(t *testing.T, e *env) string {
	t.Helper()
	s := snapshot(t, e.Dir)
	if e.Up("wg-lab") {
		s += "\nup"
	}
	if e.Active("wg-lab") {
		s += "\nactive"
	}
	return s
}

// seenBy is wg-lab's config as a plan's probe reports it at this moment.
func seenBy(t *testing.T, e *env) []byte {
	t.Helper()
	f, err := e.n.Probe(ctx, []string{"wg-lab"})
	if err != nil {
		t.Fatal(err)
	}
	return f.Ifaces["wg-lab"].Config
}

// TestLiveWriteOnlyOverThePlannedConfig: a live write names the config it
// was planned from (Write.Have), and the node makes it only over that one.
// "wg syncconf" loads peers and keys and nothing else, so over another
// config the file and the interface end up apart, in MTU or address, and
// no plan shows it. Before, the node went ahead whatever it held: when its
// timer had undone an unconfirmed change after the plan was made, the write
// planned to settle that change put the new file over the restored one and
// loaded it live.
func TestLiveWriteOnlyOverThePlannedConfig(t *testing.T) {
	const refused = "wg-lab.conf changed on this node after wglink planned this change"
	live := func(e *env, port string, have []byte) error {
		w := Write{Iface: "wg-lab", Config: withPort(port), Mode: wgconf.Live, Have: have}
		if e.n.Service == "systemd" {
			w.Revert = time.Minute
		}
		_, err := e.n.Write(ctx, w)
		return err
	}
	// edit changes the config as a hand edit does; wglink's marker stays.
	edit := func(e *env) { e.WriteFile("wg-lab.conf", readFile(e.Dir, "wg-lab.conf")+"# a note\n") }
	// nothing checks a refusal that must leave the node as it was.
	nothing := func(t *testing.T, e *env, err error, before string, logged int) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), refused) || !strings.Contains(err.Error(), "so wglink changed nothing; plan again") {
			t.Errorf("Write = %v", err)
		}
		if after := nodeState(t, e); after != before {
			t.Errorf("the refused write changed the node:\nbefore:\n%s\nafter:\n%s", before, after)
		}
		for _, cmd := range []string{"syncconf", "systemd-run", "systemctl stop", "restart", "enable", "wg-quick"} {
			if did := e.Log()[logged:]; strings.Contains(did, cmd) {
				t.Errorf("the refused write ran %q:\n%s", cmd, did)
			}
		}
	}
	for name, shell := range nodetest.Shells(t) {
		t.Run(name+"/over the config the plan saw", func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			if err := live(e, "51821", seenBy(t, e)); err != nil {
				t.Fatal(err)
			}
			if got := portOf(e, "wg-lab.conf"); got != "51821" || !strings.Contains(e.Log(), "wg syncconf wg-lab") {
				t.Errorf("port %s in place; commands:\n%s", got, e.Log())
			}
		})
		// The write the plan makes of a change that waits: it finds the
		// config it saw, and the change with it.
		t.Run(name+"/over a change that waits", func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			change(t, e, "51821")
			if err := live(e, "51821", seenBy(t, e)); err != nil {
				t.Fatal(err)
			}
			if err := e.n.Confirm(ctx, "wg-lab"); err != nil {
				t.Fatal(err)
			}
			if got, prev := portOf(e, "wg-lab.conf"), portOf(e, "wg-lab.conf.prev"); got != "51821" || prev != "51820" || len(leftovers(e)) > 0 {
				t.Errorf("port %s in place, .prev %s, left behind %v", got, prev, leftovers(e))
			}
		})
		// The sign-off's case: the plan saw the unconfirmed config, and
		// the timer put the confirmed one back before the write came.
		t.Run(name+"/the timer undid the change first", func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			change(t, e, "51821")
			have := seenBy(t, e)
			e.FireRevert("wg-lab")
			before, logged := nodeState(t, e), len(e.Log())
			nothing(t, e, live(e, "51821", have), before, logged)
			if got := portOf(e, "wg-lab.conf"); got != "51820" {
				t.Errorf("port %s in place, want the restored 51820", got)
			}
		})
		// The same a moment later: the timer runs out when the write has
		// looked at the config already and is about to stop the timer.
		t.Run(name+"/the timer undoes the change during the write", func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			change(t, e, "51821")
			have := seenBy(t, e)
			hold := e.Hold("stop")
			done := make(chan error, 1)
			go func() { done <- live(e, "51821", have) }()
			hold.Reached()
			e.FireRevert("wg-lab")
			logged := len(e.Log())
			hold.Release()
			err := <-done
			if err == nil || !strings.Contains(err.Error(), refused) || !strings.Contains(err.Error(), "so wglink changed nothing; plan again") {
				t.Errorf("Write = %v", err)
			}
			if got := portOf(e, "wg-lab.conf"); got != "51820" || len(leftovers(e)) > 0 || strings.Contains(e.Log()[logged:], "syncconf") {
				t.Errorf("port %s in place, left behind %v; commands after the timer:\n%s", got, leftovers(e), e.Log()[logged:])
			}
		})
		// A config edited after the plan, while a change waits: the write
		// stops before it touches that change's timer.
		t.Run(name+"/an edit while a change waits", func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			change(t, e, "51821")
			have := seenBy(t, e)
			edit(e)
			before, logged := nodeState(t, e), len(e.Log())
			nothing(t, e, live(e, "51822", have), before, logged)
			if !e.Timer("wg-lab") || pendingOf(t, e) != PendingArmed {
				t.Errorf("the waiting change lost its timer: timer %v, pending %v", e.Timer("wg-lab"), pendingOf(t, e))
			}
			e.FireRevert("wg-lab")
			if got := portOf(e, "wg-lab.conf"); got != "51820" || len(leftovers(e)) > 0 {
				t.Errorf("after the timer: port %s, left behind %v", got, leftovers(e))
			}
		})
		// The same edit a moment later, when the write has stopped the
		// timer: it writes nothing, and says what it leaves.
		t.Run(name+"/an edit during the write", func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			change(t, e, "51821")
			have := seenBy(t, e)
			hold := e.Hold("stop")
			done := make(chan error, 1)
			go func() { done <- live(e, "51822", have) }()
			hold.Reached()
			edit(e)
			logged := len(e.Log())
			hold.Release()
			err := <-done
			if err == nil || !strings.Contains(err.Error(), refused) || !strings.Contains(err.Error(), "an earlier change to wg-lab that wasn't confirmed stays there, and its timer is stopped") ||
				strings.Contains(err.Error(), "changed nothing") {
				t.Errorf("Write = %v", err)
			}
			if conf := readFile(e.Dir, "wg-lab.conf"); portOf(e, "wg-lab.conf") != "51821" || !strings.Contains(conf, "# a note") || strings.Contains(e.Log()[logged:], "syncconf") {
				t.Errorf("the edited config isn't in place as it was, or was loaded:\n%s\n%s", hidePrivate(conf), e.Log()[logged:])
			}
			if got, kept := pendingOf(t, e), portOf(e, "wg-lab.conf.revert"); got != PendingStale || kept != "51820" {
				t.Errorf("pending %v, want stale; the backup holds port %q, want 51820", got, kept)
			}
			// The next write takes the waiting change up as before.
			change(t, e, "51823")
			if err := e.n.Confirm(ctx, "wg-lab"); err != nil {
				t.Fatal(err)
			}
			if got, prev := portOf(e, "wg-lab.conf"), portOf(e, "wg-lab.conf.prev"); got != "51823" || prev != "51820" || len(leftovers(e)) > 0 {
				t.Errorf("after the next change: port %s, .prev %s, left behind %v", got, prev, leftovers(e))
			}
		})
		t.Run(name+"/the config is gone", func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			have := seenBy(t, e)
			e.SetDown("wg-lab")
			os.Remove(filepath.Join(e.Dir, "wg-lab.conf"))
			before, logged := nodeState(t, e), len(e.Log())
			nothing(t, e, live(e, "51821", have), before, logged)
		})
		t.Run(name+"/without systemd", func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			e := setup(t, shell, "none")
			e.n.EnsureKey(ctx, "wg-lab")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51820")}); err != nil {
				t.Fatal(err)
			}
			have := seenBy(t, e)
			edit(e)
			before, logged := nodeState(t, e), len(e.Log())
			nothing(t, e, live(e, "51821", have), before, logged)
			// Planned again, from what is there now, it goes through.
			if err := live(e, "51821", seenBy(t, e)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestWriteHaveIsWhatProbeSends: Have is text a node sent, on its way back
// to that node inside a script. Only text of the form the scripts' public
// function prints is sent; anything else is refused here.
func TestWriteHaveIsWhatProbeSends(t *testing.T) {
	e := setup(t, nodetest.Shell(t), "systemd")
	for _, have := range []string{
		"PrivateKey = cHJpdmF0ZSBrZXkgcHJpdmF0ZSBrZXkgcHJpdmF0ZSE=\n",
		"[Interface]\nAddress = 10.99.0.1/24",
		"[Interface]\x00\n",
		"PostUp = touch /tmp/x\n",
		"'; touch /tmp/x; '\n",
	} {
		_, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false), Mode: wgconf.Live, Have: []byte(have)})
		if err == nil || !strings.Contains(err.Error(), "isn't in the form wglink's scripts send one in") {
			t.Errorf("Write with Have %q = %v", have, err)
		}
	}
	if e.Log() != "" {
		t.Errorf("a refused Write ran commands on the node:\n%s", e.Log())
	}
	// What a probe sends is taken.
	e.n.EnsureKey(ctx, "wg-lab")
	if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false)}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false), Mode: wgconf.Live, Have: seenBy(t, e)}); err != nil {
		t.Errorf("Write with the probe's own text: %v", err)
	}
}

// TestTimerThatCantBeSet: if systemd-run fails, a first change leaves
// nothing that says one is waiting, and a change that was already waiting
// keeps its backup and shows as waiting without a timer.
func TestTimerThatCantBeSet(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			e.WriteStub("no-timers", "")
			_, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51821"), Revert: time.Minute})
			var armed *ArmedError
			if err == nil || !strings.Contains(err.Error(), "couldn't set the timer") || errors.As(err, &armed) {
				t.Fatalf("write: %v", err)
			}
			if got := portOf(e, "wg-lab.conf"); got != "51820" {
				t.Errorf("port %s in place after a write that set no timer", got)
			}
			if left := leftovers(e); len(left) > 0 || pendingOf(t, e) != NotPending {
				t.Errorf("left behind: %v, pending %v", left, pendingOf(t, e))
			}

			os.Remove(filepath.Join(e.Stub, "no-timers"))
			change(t, e, "51821")
			e.WriteStub("no-timers", "")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51822"), Revert: time.Minute}); err == nil {
				t.Fatal("a write that set no timer succeeded")
			}
			if got := portOf(e, "wg-lab.conf"); got != "51821" {
				t.Errorf("port %s in place", got)
			}
			if got := portOf(e, "wg-lab.conf.revert"); got != "51820" {
				t.Errorf("the backup holds port %s", got)
			}
			if got := pendingOf(t, e); got != PendingStale {
				t.Errorf("pending: %v, want stale", got)
			}
		})
	}
}

// TestStartLimit: systemd starts a unit only so many times in a short
// while, and a restart past that stops the unit and leaves it stopped.
// wglink's own restarts, and the timer's, clear the count first.
func TestStartLimit(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			e.WriteStub("start-limit", "2\n")
			for _, port := range []string{"51821", "51822", "51823", "51824"} {
				if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort(port), Mode: wgconf.Restart}); err != nil {
					t.Fatalf("restart for port %s: %v", port, err)
				}
				if !e.Up("wg-lab") {
					t.Fatalf("wg-lab is down after the restart for port %s", port)
				}
			}
			// The timer's restart comes on top of the starts since the
			// change it undoes: that change's own, and here one more.
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51825"), Mode: wgconf.Restart, Revert: time.Minute}); err != nil {
				t.Fatal(err)
			}
			e.Systemctl("restart", "wg-quick@wg-lab.service")
			e.FireRevert("wg-lab")
			if !e.Up("wg-lab") || !e.Active("wg-lab") || portOf(e, "wg-lab.conf") != "51824" {
				t.Errorf("after the timer: up %v, active %v, port %s\n%s", e.Up("wg-lab"), e.Active("wg-lab"), portOf(e, "wg-lab.conf"), e.Log())
			}
		})
	}
}

// TestParsePending: what the probe makes of "@pending".
func TestParsePending(t *testing.T) {
	for arg, want := range map[string]Pending{"armed": PendingArmed, "stale": PendingStale, "": PendingStale, "something else": PendingStale} {
		f, err := parseProbe([]byte("@probe 1\n@iface wg-lab\n@pending " + arg + "\n@end\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := f.Ifaces["wg-lab"].Pending; got != want {
			t.Errorf("@pending %q = %v, want %v", arg, got, want)
		}
	}
	f, err := parseProbe([]byte("@probe 1\n@iface wg-lab\n@end\n"))
	if err != nil || f.Ifaces["wg-lab"].Pending != NotPending {
		t.Errorf("without @pending: %v %v", f, err)
	}
}
