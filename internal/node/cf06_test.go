package node

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gureetk/wglink/internal/nodetest"
)

// CF-06: confirm.sh and the script the revert timer runs must never both
// act on one change. Before, confirm.sh went by whether the script file
// existed and its service was "active", and the script decided when it ran
// whether to put the old config back or to remove a new interface, by
// whether IFACE.conf.revert existed. A confirm that passed its check a
// moment before the script started then either reported a change as kept
// that the script undid, or deleted the backup under the script, which took
// that for a new interface: it disabled the unit and deleted the config of
// an interface that had been there all along (Stage 0.2, item 5).

// revertUnit is the service systemd-run makes for wg-lab's revert timer.
const revertUnit = "wglink-revert-wg-lab.service"

// pendingChange is a fake node with wg-lab up on port 51820, confirmed, and
// a change to port 51821 written with a revert timer and not yet confirmed.
type pendingChange struct {
	*env
	t      *testing.T
	before string // wg-lab.conf before the change
}

func newPendingChange(t *testing.T, shell []string) *pendingChange {
	t.Helper()
	nodetest.NeedStubs(t, shell)
	e := setup(t, shell, "systemd")
	e.n.EnsureKey(ctx, "wg-lab")
	if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false)}); err != nil {
		t.Fatal(err)
	}
	p := &pendingChange{env: e, t: t, before: readFile(e.Dir, "wg-lab.conf")}
	changed := bytes.Replace(rendered(false), []byte("51820"), []byte("51821"), 1)
	if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: changed, Revert: time.Minute}); err != nil {
		t.Fatal(err)
	}
	if !e.Timer("wg-lab") {
		t.Fatal("no timer armed")
	}
	os.Remove(filepath.Join(e.Stub, "log"))
	return p
}

// kept checks that the change is in place and the interface as the write
// left it: up, its unit active, nothing disabled or deleted.
func (p *pendingChange) kept() {
	p.t.Helper()
	conf := readFile(p.Dir, "wg-lab.conf")
	if !strings.Contains(conf, "ListenPort = 51821") {
		p.t.Errorf("the change is not in place; wg-lab.conf:\n%s", hidePrivate(conf))
	}
	p.running()
}

// undone checks that the config from before the change is back and loaded.
func (p *pendingChange) undone() {
	p.t.Helper()
	if conf := readFile(p.Dir, "wg-lab.conf"); conf != p.before {
		p.t.Errorf("the old config is not back; wg-lab.conf:\n%s", hidePrivate(conf))
	}
	if !strings.Contains(p.Log(), "systemctl restart wg-quick@wg-lab.service\n") {
		p.t.Errorf("the old config was not loaded:\n%s", p.Log())
	}
	p.running()
}

func (p *pendingChange) running() {
	p.t.Helper()
	if _, err := os.Stat(filepath.Join(p.Stub, "active", "wg-quick@wg-lab.service")); err != nil || !p.Up("wg-lab") {
		p.t.Errorf("wg-lab is down, or its unit is no longer active:\n%s", p.Log())
	}
	if strings.Contains(p.Log(), "systemctl disable") {
		p.t.Errorf("the unit was disabled:\n%s", p.Log())
	}
}

// settled checks that nothing of the change's bookkeeping is left: once a
// change is confirmed or undone, only the config, its .prev and the key
// stay.
func (p *pendingChange) settled() {
	p.t.Helper()
	entries, err := os.ReadDir(p.Dir)
	if err != nil {
		p.t.Fatal(err)
	}
	for _, en := range entries {
		switch en.Name() {
		case "wg-lab.conf", "wg-lab.conf.prev", "wg-lab.key":
		default:
			p.t.Errorf("%s is left behind", en.Name())
		}
	}
}

// hidePrivate keeps keys out of test logs.
func hidePrivate(conf string) string {
	var b strings.Builder
	for _, line := range strings.SplitAfter(conf, "\n") {
		if !strings.HasPrefix(line, "PrivateKey") {
			b.WriteString(line)
		}
	}
	return b.String()
}

// TestConfirmAgainstRevert runs confirm.sh and the timer's script against
// each other in the orders that went wrong, each side slowed where the
// other must get in. systemd says nothing of the script's service here
// ("inactive", no job), as it does for the moment between queuing the
// service and starting it, so only the two sides' own claim decides.
func TestConfirmAgainstRevert(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			// The script has put the old config back and is restarting the
			// interface when confirm.sh runs. Before: "confirmed", with the
			// old config back.
			t.Run("the script acts first", func(t *testing.T) {
				p := newPendingChange(t, shell)
				hold := p.Hold("restart")
				script := p.StartRevert("wg-lab")
				hold.Reached()
				err := p.n.Confirm(ctx, "wg-lab")
				hold.Release()
				if out, err := script.Wait(); err != nil {
					t.Fatalf("the timer's script: %v\n%s", err, out)
				}
				if err == nil || !strings.Contains(err.Error(), "already undid the change to wg-lab") {
					t.Errorf("confirm, while the timer's script was undoing the change: %v", err)
				}
				p.undone()
				p.settled()
			})

			// systemd has started the script, and the shell has opened it,
			// when confirm.sh runs from start to end. Before: confirm.sh
			// deleted the backup, and the script, finding none, disabled
			// the unit and deleted the config.
			t.Run("confirm acts first, the script already started", func(t *testing.T) {
				p := newPendingChange(t, shell)
				hold := p.HoldRevertScript("wg-lab")
				script := p.StartRevert("wg-lab")
				hold.Reached()
				if err := p.n.Confirm(ctx, "wg-lab"); err != nil {
					t.Errorf("confirm, before the timer's script did anything: %v", err)
				}
				hold.Release()
				if out, err := script.Wait(); err != nil {
					t.Fatalf("the timer's script: %v\n%s", err, out)
				}
				p.kept()
				p.settled()
				if log := p.Log(); strings.Contains(log, "systemctl restart") || strings.Contains(log, "wg-quick") {
					t.Errorf("the timer's script acted on a change that was confirmed:\n%s", log)
				}
			})

			// confirm.sh has decided to keep the change and is still
			// cleaning up when the script runs from start to end. Before:
			// the script put the old config back, and confirm.sh then said
			// "confirmed".
			t.Run("confirm acts first and is slow", func(t *testing.T) {
				p := newPendingChange(t, shell)
				script := p.ExpireRevert("wg-lab")
				hold := p.Hold("reset-failed")
				confirmed := make(chan error, 1)
				go func() { confirmed <- p.n.Confirm(ctx, "wg-lab") }()
				hold.Reached()
				// A script that goes on gets to a systemctl call of its
				// own, at the same hold. It is given ten seconds to end,
				// then let go and reported, so that this test fails
				// instead of waiting until go test gives up.
				endsByItself(t, script.Start(), hold)
				hold.Release()
				if err := <-confirmed; err != nil {
					t.Errorf("confirm: %v", err)
				}
				p.kept()
				p.settled()
				if log := p.Log(); strings.Contains(log, "systemctl restart") || strings.Contains(log, "wg-quick") {
					t.Errorf("the timer's script acted on a change that was being confirmed:\n%s", log)
				}
			})
		})
	}
}

// TestConfirmWhenTheTimerRanOut: once the timer has run out, systemd has
// its service queued to start, then starting, then running. confirm.sh
// leaves a change alone in each of those states and says it is being
// undone, and the script then undoes it. Before, it went by "is-active",
// which is false for a queued and for a starting service.
func TestConfirmWhenTheTimerRanOut(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		for _, c := range []struct{ name, file, content string }{
			{"queued", "job." + revertUnit, "4242"},
			{"activating", "state." + revertUnit, "activating"},
			{"active", "state." + revertUnit, "active"},
			{"deactivating", "state." + revertUnit, "deactivating"},
		} {
			t.Run(name+"/"+c.name, func(t *testing.T) {
				p := newPendingChange(t, shell)
				script := p.ExpireRevert("wg-lab")
				p.WriteStub(c.file, c.content+"\n")
				err := p.n.Confirm(ctx, "wg-lab")
				if err == nil || !strings.Contains(err.Error(), "its timer is already undoing the change to wg-lab") {
					t.Errorf("confirm with the timer's service %s: %v", c.name, err)
				}
				// The script still finds everything it needs.
				os.Remove(filepath.Join(p.Stub, c.file))
				p.kept()
				if out, err := script.Start().Wait(); err != nil {
					t.Fatalf("the timer's script: %v\n%s", err, out)
				}
				p.undone()
				p.settled()
			})
		}
	}
}

// TestRevertModeIsFixed: what the timer's script does was decided when the
// change was written. A script made to put a config back never takes the
// other branch, removing the interface, when its backup is gone: it stops,
// and the interface stays as it is.
func TestRevertModeIsFixed(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			p := newPendingChange(t, shell)
			if err := os.Remove(filepath.Join(p.Dir, "wg-lab.conf.revert")); err != nil {
				t.Fatal(err)
			}
			if out, err := p.StartRevert("wg-lab").Wait(); err == nil {
				t.Errorf("the timer's script reported success without a backup to put back:\n%s", out)
			}
			p.kept()
			if log := p.Log(); strings.Contains(log, "systemctl") || strings.Contains(log, "wg-quick") {
				t.Errorf("the timer's script went on without its backup:\n%s", log)
			}

			// And a script made to remove a new interface doesn't look
			// for a backup: one left under that name is not put in place.
			p.n.EnsureKey(ctx, "wg-new")
			if _, err := p.n.Write(ctx, Write{Iface: "wg-new", Config: rendered(false), Revert: time.Minute}); err != nil {
				t.Fatal(err)
			}
			p.WriteFile("wg-new.conf.revert", "# left by something else\n")
			p.FireRevert("wg-new")
			if conf := readFile(p.Dir, "wg-new.conf"); conf != "" || p.Up("wg-new") {
				t.Errorf("a new interface that wasn't confirmed is still there; wg-new.conf:\n%s", hidePrivate(conf))
			}
			if script := readFile(p.Dir, ".wg-lab.revert") + readFile(p.Dir, ".wg-new.revert"); strings.Contains(script, "if [ -f") {
				t.Errorf("the timer's script still decides what to do when it runs:\n%s", script)
			}
		})
	}
}

// TestConfirmNeedsAPendingChange: confirming again, or with nothing to
// confirm, fails and changes nothing; and removing an interface while a
// change to it waits leaves none of the change's files.
func TestConfirmNeedsAPendingChange(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			p := newPendingChange(t, shell)
			if err := p.n.Confirm(ctx, "wg-lab"); err != nil {
				t.Fatal(err)
			}
			p.kept()
			p.settled()
			if err := p.n.Confirm(ctx, "wg-lab"); err == nil || !strings.Contains(err.Error(), "already undid the change to wg-lab") {
				t.Errorf("a second confirm: %v", err)
			}
			p.kept()
			p.settled()

			q := newPendingChange(t, shell)
			if _, err := q.n.Remove(ctx, "wg-lab"); err != nil {
				t.Fatal(err)
			}
			if entries, _ := os.ReadDir(q.Dir); len(entries) != 0 {
				var names []string
				for _, en := range entries {
					names = append(names, en.Name())
				}
				t.Errorf("removing wg-lab left %s", strings.Join(names, ", "))
			}
		})
	}
}
