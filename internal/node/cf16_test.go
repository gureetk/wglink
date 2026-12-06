package node

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/wgconf"
)

// CF-16: a script that is cut off leaves no file with a key in it on its
// way, and what wglink keeps of an old config is no wider than the config
// and holds no key that was replaced.

// cut runs a script on the fake and cuts it off once it waits at the
// hold: with a signal to its shell, or, for signal 0, by dropping the
// connection it prints to.
type cut struct {
	f    *nodetest.Fake
	hold *nodetest.Hold
	sig  syscall.Signal
}

func (c cut) String() string { return "fake" }

func (c cut) Run(_ context.Context, _ []string, stdin []byte) ([]byte, error) {
	started := takesHUP()
	run := c.f.Start(stdin)
	started()
	c.hold.Reached()
	if c.sig != 0 {
		run.Signal(c.sig)
	} else {
		run.Disconnect()
	}
	c.hold.Release()
	stdout, stderr, status := run.Wait()
	if status != 0 {
		return []byte(stdout), &runner.ExitError{Target: "fake", Code: status, Stderr: stderr}
	}
	return []byte(stdout), nil
}

// takesHUP makes a program that is started before the returned function is
// called take SIGHUP, also when the tests themselves run with it ignored,
// as under nohup or from a shell that started them in the background. An
// ignored signal stays ignored in every program started from there, and a
// shell can't trap a signal that was ignored when it started, so a script
// would sit through the HUP that is to cut it off, and the HUP cases would
// fail by themselves. A signal that Go has a handler for is back at its
// default in a program Go starts; afterwards the tests treat it as before.
// Each time, whether or not it was ignored: signal.Ignored says no from
// the first Notify on, though Stop puts the ignoring back.
func takesHUP() (started func()) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP)
	return func() { signal.Stop(c) }
}

// cuts are the ways a script on a node ends early: the signals a shell
// gets when its session or its connection goes, and SIGPIPE at the next
// line it prints once nothing reads its output.
var cuts = []struct {
	name string
	sig  syscall.Signal
}{
	{"HUP", syscall.SIGHUP}, {"INT", syscall.SIGINT}, {"TERM", syscall.SIGTERM}, {"connection gone", 0},
}

// files lists the fake's config directory.
func files(t *testing.T, e *env) []string {
	t.Helper()
	entries, err := os.ReadDir(e.Dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, en := range entries {
		names = append(names, en.Name())
	}
	return names
}

// only fails the test for each file in the fake's directory that isn't one
// of want.
func only(t *testing.T, e *env, want ...string) {
	t.Helper()
	for _, name := range files(t, e) {
		ok := false
		for _, w := range want {
			ok = ok || name == w
		}
		if !ok {
			t.Errorf("%s is left behind (it holds: %s)", name, kinds(readFile(e.Dir, name)))
		}
	}
}

// kinds says what of a file's content matters here, without printing it.
func kinds(content string) string {
	var has []string
	for _, k := range []string{"priv0", "PrivateKey", "PresharedKey", "psk"} {
		if strings.Contains(content, k) {
			has = append(has, k)
		}
	}
	if len(has) == 0 {
		return "no key"
	}
	return strings.Join(has, ", ")
}

// TestCutOffScriptsLeaveNoKeys cuts each script that makes files off in
// the middle, under every shell, in each of the ways a script ends early.
// Before, write.sh cleaned up from an EXIT trap alone, which dash and
// busybox sh don't run when a signal ends them, and key.sh and psk.sh had
// no trap at all.
func TestCutOffScriptsLeaveNoKeys(t *testing.T) {
	const psk = "pskpskpskpskpskpskpskpskpskpskpskpskpskpsk0="
	for name, shell := range nodetest.Shells(t) {
		for _, c := range cuts {
			// The new config, with the private key, is written and waits
			// for the timer to be set.
			t.Run(name+"/write, the new config/"+c.name, func(t *testing.T) {
				e := confirmedAt(t, shell, "51820")
				n := Node{Runner: cut{e.Fake, e.Hold("reset-failed"), c.sig}, Dir: e.Dir, Service: "systemd"}
				if _, err := n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51821"), Revert: time.Minute}); err == nil {
					t.Error("a write that was cut off reported success")
				}
				for _, f := range files(t, e) {
					if strings.HasSuffix(f, ".new") {
						t.Errorf("%s is left behind (it holds: %s)", f, kinds(readFile(e.Dir, f)))
					}
				}
			})
			// A live load: the stripped copies of the config hold the
			// private key and the preshared keys, and wg reads one.
			t.Run(name+"/write, the stripped config/"+c.name, func(t *testing.T) {
				nodetest.NeedStubs(t, shell)
				e := setup(t, shell, "systemd")
				e.n.EnsureKey(ctx, "wg-lab")
				if err := e.n.SetPSKs(ctx, "wg-lab", map[string]string{"nas": psk}); err != nil {
					t.Fatal(err)
				}
				if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true)}); err != nil {
					t.Fatal(err)
				}
				n := Node{Runner: cut{e.Fake, e.Hold("wg-syncconf"), c.sig}, Dir: e.Dir, Service: "systemd"}
				if _, err := n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true), Mode: wgconf.Live}); err == nil {
					t.Error("a write that was cut off reported success")
				}
				only(t, e, "wg-lab.conf", "wg-lab.conf.prev", "wg-lab.key", "wg-lab.psk.nas")
			})
		}
		// These two have printed nothing yet when they hold a key in a
		// file that isn't in its place, so only a signal cuts them there.
		for _, c := range cuts[:3] {
			t.Run(name+"/key/"+c.name, func(t *testing.T) {
				nodetest.NeedStubs(t, shell)
				e := setup(t, shell, "systemd")
				n := Node{Runner: cut{e.Fake, e.Hold("wg-genkey"), c.sig}, Dir: e.Dir, Service: "systemd"}
				if _, _, err := n.EnsureKey(ctx, "wg-lab"); err == nil {
					t.Error("a key script that was cut off reported success")
				}
				only(t, e)
			})
			t.Run(name+"/psk/"+c.name, func(t *testing.T) {
				nodetest.NeedStubs(t, shell)
				e := setup(t, shell, "systemd")
				n := Node{Runner: cut{e.Fake, e.HoldTool("chmod"), c.sig}, Dir: e.Dir, Service: "systemd"}
				if err := n.SetPSKs(ctx, "wg-lab", map[string]string{"nas": psk}); err == nil {
					t.Error("a key script that was cut off reported success")
				}
				only(t, e)
			})
			// A removal holds what wg-quick prints in a file while that runs.
			t.Run(name+"/remove, what wg-quick printed/"+c.name, func(t *testing.T) {
				nodetest.NeedStubs(t, shell)
				e := setup(t, shell, "none")
				e.n.EnsureKey(ctx, "wg-lab")
				if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51820")}); err != nil {
					t.Fatal(err)
				}
				e.WriteStub("hook-says", "a hook's text\n")
				n := Node{Runner: cut{e.Fake, e.Hold("wg-quick-down"), c.sig}, Dir: e.Dir, Service: "none"}
				if _, err := n.Remove(ctx, "wg-lab"); err == nil {
					t.Error("a removal that was cut off reported success")
				}
				// Cut off before it deleted anything, so the rest is there.
				only(t, e, "wg-lab.conf", "wg-lab.key")
				if _, err := e.n.Remove(ctx, "wg-lab"); err != nil {
					t.Fatalf("removing again: %v", err)
				}
				only(t, e)
			})
			// No key here, but a file all the same: where pvesh's errors go.
			t.Run(name+"/discover/"+c.name, func(t *testing.T) {
				nodetest.NeedStubs(t, shell)
				e := setup(t, shell, "systemd")
				tmp := t.TempDir()
				e.SetEnv("TMPDIR", tmp)
				script, err := build("discover", map[string]string{"WG_GUESTS": "lxc/101", "WG_PVE_NODE": "pve1"})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := (cut{e.Fake, e.Hold("pvesh"), c.sig}).Run(ctx, nil, script); err == nil {
					t.Error("a discovery that was cut off reported success")
				}
				if left, _ := os.ReadDir(tmp); len(left) > 0 {
					t.Errorf("%s is left behind in the temporary directory", left[0].Name())
				}
			})
		}
	}
}

// TestCutOffConfirmFinishes: a confirmation that a signal cuts off after
// it has renamed the pending file still settles the change. From the
// rename on nothing undoes the change, and before, the backup, the timer's
// script and the renamed file stayed until the next write with a timer.
func TestCutOffConfirmFinishes(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		for _, c := range cuts[:3] {
			t.Run(name+"/"+c.name, func(t *testing.T) {
				e := confirmedAt(t, shell, "51820")
				change(t, e, "51821")
				n := Node{Runner: cut{e.Fake, e.Hold("reset-failed"), c.sig}, Dir: e.Dir, Service: "systemd"}
				if err := n.Confirm(ctx, "wg-lab"); err == nil {
					t.Error("a confirmation that was cut off reported success")
				}
				only(t, e, "wg-lab.conf", "wg-lab.conf.prev", "wg-lab.key")
				if portOf(e, "wg-lab.conf") != "51821" || portOf(e, "wg-lab.conf.prev") != "51820" || e.Timer("wg-lab") {
					t.Errorf("port %s in place, .prev %s, timer %v", portOf(e, "wg-lab.conf"), portOf(e, "wg-lab.conf.prev"), e.Timer("wg-lab"))
				}
				if got := pendingOf(t, e); got != NotPending {
					t.Errorf("pending: %v", got)
				}
			})
		}
	}
}

// TestConfirmFinishesOnlyItsOwn: a marker that an earlier confirmation left
// when it was killed outright doesn't make a later one settle a change it
// never took: here the timer has run out, and the change is the timer's.
func TestConfirmFinishesOnlyItsOwn(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			change(t, e, "51821")
			e.WriteFile(".wg-lab.confirming", "")
			script := e.ExpireRevert("wg-lab")
			e.WriteStub("job."+revertUnit, "7\n")
			if err := e.n.Confirm(ctx, "wg-lab"); err == nil || !strings.Contains(err.Error(), "is already undoing") {
				t.Fatalf("confirm: %v", err)
			}
			for _, f := range []string{"wg-lab.conf.revert", ".wg-lab.revert", ".wg-lab.pending"} {
				if _, err := os.Stat(filepath.Join(e.Dir, f)); err != nil {
					t.Errorf("the refused confirmation took %s away", f)
				}
			}
			os.Remove(filepath.Join(e.Stub, "job."+revertUnit))
			if out, err := script.Start().Wait(); err != nil {
				t.Fatalf("the timer's script: %v\n%s", err, out)
			}
			if got := portOf(e, "wg-lab.conf"); got != "51820" {
				t.Errorf("after the timer: port %s", got)
			}
		})
	}
}

// TestWriteClearsWhatWasLeft: a backup or a timer's script with no change
// waiting is what a run that was killed outright left. The next write
// deletes them, also one without a timer, which makes neither.
func TestWriteClearsWhatWasLeft(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			e.WriteFile("wg-lab.conf.revert", readFile(e.Dir, "wg-lab.conf"))
			e.WriteFile(".wg-lab.revert", "#!/bin/sh\n")
			e.WriteFile(".wg-lab.confirming", "")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51821")}); err != nil {
				t.Fatal(err)
			}
			only(t, e, "wg-lab.conf", "wg-lab.conf.prev", "wg-lab.key")

			e.WriteFile("wg-lab.conf.revert", readFile(e.Dir, "wg-lab.conf"))
			e.WriteFile(".wg-lab.revert", "#!/bin/sh\n")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51822")}); err != nil {
				t.Fatal(err)
			}
			only(t, e, "wg-lab.conf", "wg-lab.conf.prev", "wg-lab.key")
		})
	}
}

// killed kills a script's shell outright, as a kill -9, an OOM kill or a
// power cut ends it: no trap runs, so its cleanup doesn't either. The
// command it waits in at the hold goes on once the hold lets it go, and
// has ended when this returns.
func killed(t *testing.T, run *nodetest.Run, hold *nodetest.Hold) {
	t.Helper()
	run.Signal(syscall.SIGKILL)
	for start := time.Now(); !run.Ended(); time.Sleep(5 * time.Millisecond) {
		if time.Since(start) > 20*time.Second {
			t.Fatal("the shell outlived SIGKILL")
		}
	}
	hold.Release()
	run.Wait()
}

// leftOver checks that a file a killed script left in the fake's directory
// is as that script made it: a regular file of the user the scripts run
// as, that only that user can read, with a key in it.
func leftOver(t *testing.T, e *env, name string) {
	t.Helper()
	fi, err := os.Lstat(filepath.Join(e.Dir, name))
	if err != nil {
		t.Fatalf("the killed script left no %s: %v", name, err)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
		t.Errorf("%s isn't the scripts' user's: %v", name, fi.Sys())
	}
	if m := mode(t, e, name); m != 0o600 {
		t.Errorf("%s has mode %v, want 0600", name, m)
	}
	if kinds(readFile(e.Dir, name)) == "no key" {
		t.Errorf("%s holds no key", name)
	}
}

// TestWriteClearsKeysAKilledScriptLeft (RA6-01): a rotation killed outright
// while "wg genkey" writes leaves IFACE.key.new, a whole private key that
// never got to its place, and psk.sh killed before its move leaves
// IFACE.psk.PEER.new. Before, only those scripts' next runs and a removal
// deleted them, and an apply with no key to make or store runs neither, so
// they stayed through every later write. The next write deletes them, and
// leaves the key in place and the config as they were, root's alone.
func TestWriteClearsKeysAKilledScriptLeft(t *testing.T) {
	const psk = "pskpskpskpskpskpskpskpskpskpskpskpskpskpsk0="
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			key := privateKey(e)

			run, hold := rotating(t, e)
			killed(t, run, hold)
			leftOver(t, e, "wg-lab.key.new")
			if privateKey(e) != key {
				t.Fatal("the killed rotation replaced the key")
			}

			hold = e.HoldTool("chmod")
			s := &started{f: e.Fake}
			Node{Runner: s, Dir: e.Dir, Service: e.n.Service}.SetPSKs(ctx, "wg-lab", map[string]string{"nas": psk})
			hold.Reached()
			killed(t, s.run, hold)
			leftOver(t, e, "wg-lab.psk.nas.new")

			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51821")}); err != nil {
				t.Fatal(err)
			}
			only(t, e, "wg-lab.conf", "wg-lab.conf.prev", "wg-lab.key")
			if privateKey(e) != key {
				t.Error("the write changed the key in place")
			}
			for _, f := range files(t, e) {
				if m := mode(t, e, f); m != 0o600 {
					t.Errorf("%s has mode %v after the write, want 0600", f, m)
				}
			}
		})
	}
}

// TestRemoveDeletesEverything: remove.sh deletes every file wglink makes
// for the interface, also the ones a script that was killed outright can
// leave. Before, the stripped configs, the key on its way and the other
// ".new" files survived a removal.
func TestRemoveDeletesEverything(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			for _, f := range []string{
				"wg-lab.conf.new", "wg-lab.conf.prev", "wg-lab.conf.revert", "wg-lab.key.new",
				"wg-lab.psk.nas", "wg-lab.psk.nas.new", "wg-lab.psk.pi.new",
				".wg-lab.strip", ".wg-lab.strip.raw", ".wg-lab.err",
				".wg-lab.pending", ".wg-lab.rearming", ".wg-lab.confirming", ".wg-lab.reverting", ".wg-lab.revert",
			} {
				e.WriteFile(f, "PrivateKey = priv0\n")
			}
			// Another interface's files stay, also those of one with an
			// older kind of name that starts like a key file's.
			others := []string{"wg-lab2.key", ".wg-lab2.strip", "wg-lab.psk.x.conf.new"}
			for _, f := range others {
				e.WriteFile(f, "kept\n")
			}
			if _, err := e.n.Remove(ctx, "wg-lab"); err != nil {
				t.Fatal(err)
			}
			only(t, e, others...)
			if got := files(t, e); len(got) != len(others) {
				t.Errorf("another interface's files: %v", got)
			}
		})
	}
}

// TestCutOffRemoveCanRunAgain: remove.sh deletes the config last. Without
// a config that wglink wrote it refuses to touch a name, so a removal that
// was cut off after the config had gone left files, and a drop-in, that no
// later removal would delete.
func TestCutOffRemoveCanRunAgain(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			e := setup(t, shell, "systemd")
			e.n.EnsureKey(ctx, "wg-lab")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: renderedHub(false)}); err != nil {
				t.Fatal(err)
			}
			if e.DropIn("wg-lab") == "" {
				t.Fatal("a hub without its drop-in")
			}
			// Removing the drop-in has systemd reload; cut it off there.
			n := Node{Runner: cut{e.Fake, e.Hold("daemon-reload"), syscall.SIGTERM}, Dir: e.Dir, Service: "systemd"}
			if _, err := n.Remove(ctx, "wg-lab"); err == nil {
				t.Fatal("a removal that was cut off reported success")
			}
			if _, err := os.Stat(filepath.Join(e.Dir, "wg-lab.conf")); err != nil {
				t.Errorf("the config went before the rest was done: %v", err)
			}
			if _, err := e.n.Remove(ctx, "wg-lab"); err != nil {
				t.Fatalf("removing again: %v", err)
			}
			only(t, e)
			if e.DropIn("wg-lab") != "" || e.Up("wg-lab") {
				t.Errorf("after the second removal: drop-in %q, up %v", e.DropIn("wg-lab"), e.Up("wg-lab"))
			}
		})
	}
}

// mode is a file's permission bits in the fake's directory.
func mode(t *testing.T, e *env, name string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(filepath.Join(e.Dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if !fi.Mode().IsRegular() {
		t.Errorf("%s is not a regular file: %v", name, fi.Mode())
	}
	return fi.Mode().Perm()
}

// TestBackupsAreRootOnly: a config wglink takes over can be readable by
// everyone, and wglink's copies of it were too (cp -p), with the keys the
// config holds. Copies are new files that only root can read.
func TestBackupsAreRootOnly(t *testing.T) {
	const theirs = "[Interface]\nPrivateKey = THEIR-PRIVATE-KEY\nListenPort = 51900\n"
	adopt := func(t *testing.T, shell []string, revert time.Duration) *env {
		t.Helper()
		nodetest.NeedStubs(t, shell)
		e := setup(t, shell, "systemd")
		e.n.EnsureKey(ctx, "wg-lab")
		e.WriteFile("wg-lab.conf", theirs)
		if err := os.Chmod(filepath.Join(e.Dir, "wg-lab.conf"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false), Adopt: true, Revert: revert}); err != nil {
			t.Fatal(err)
		}
		return e
	}
	for name, shell := range nodetest.Shells(t) {
		t.Run(name+"/without a timer", func(t *testing.T) {
			e := adopt(t, shell, 0)
			if m := mode(t, e, "wg-lab.conf.prev"); m != 0o600 {
				t.Errorf(".prev has mode %o", m)
			}
			// A config wglink took over is kept whole: it is the only copy.
			if readFile(e.Dir, "wg-lab.conf.prev") != theirs {
				t.Error(".prev is not the config that was taken over")
			}
		})
		t.Run(name+"/with a timer", func(t *testing.T) {
			e := adopt(t, shell, time.Minute)
			if m := mode(t, e, "wg-lab.conf.revert"); m != 0o600 {
				t.Errorf("the backup has mode %o", m)
			}
			if err := e.n.Confirm(ctx, "wg-lab"); err != nil {
				t.Fatal(err)
			}
			if m := mode(t, e, "wg-lab.conf.prev"); m != 0o600 || readFile(e.Dir, "wg-lab.conf.prev") != theirs {
				t.Errorf(".prev has mode %o", m)
			}
			// And put back by the timer, it is root's alone as well.
			e = adopt(t, shell, time.Minute)
			e.FireRevert("wg-lab")
			if m := mode(t, e, "wg-lab.conf"); m != 0o600 || readFile(e.Dir, "wg-lab.conf") != theirs {
				t.Errorf("the config the timer put back has mode %o", m)
			}
		})
	}
}

// TestNewFilesAreNew: a file with a key in it is made anew, not written
// through whatever has its name already: a file left with a wider mode, or
// a link to somewhere else.
func TestNewFilesAreNew(t *testing.T) {
	const psk = "pskpskpskpskpskpskpskpskpskpskpskpskpskpsk0="
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			e := setup(t, shell, "systemd")
			elsewhere := filepath.Join(t.TempDir(), "elsewhere")
			if err := os.WriteFile(elsewhere, []byte("as it was\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			link := func(name string) {
				t.Helper()
				if err := os.Symlink(elsewhere, filepath.Join(e.Dir, name)); err != nil {
					t.Fatal(err)
				}
			}
			link("wg-lab.key.new")
			link("wg-lab.psk.nas.new")
			link("wg-lab.conf.new")
			link("wg-lab.conf.prev")
			if _, _, err := e.n.EnsureKey(ctx, "wg-lab"); err != nil {
				t.Fatal(err)
			}
			if err := e.n.SetPSKs(ctx, "wg-lab", map[string]string{"nas": psk}); err != nil {
				t.Fatal(err)
			}
			// The second write makes a .prev; the third loads live, which
			// makes the stripped copies and reads what wg prints. Every
			// write deletes those three as it ends, so the links for them
			// are put there just before.
			for _, mode := range []wgconf.Change{wgconf.Restart, wgconf.Restart, wgconf.Live} {
				if mode == wgconf.Live {
					link(".wg-lab.strip")
					link(".wg-lab.strip.raw")
					link(".wg-lab.err")
				}
				if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true), Mode: mode}); err != nil {
					t.Fatal(err)
				}
			}
			if !strings.Contains(e.Log(), "wg syncconf wg-lab") {
				t.Fatalf("the third write didn't load live:\n%s", e.Log())
			}
			if b, _ := os.ReadFile(elsewhere); string(b) != "as it was\n" {
				t.Errorf("a file outside the directory was written through a link: it holds %s", kinds(string(b)))
			}
			for _, f := range []string{"wg-lab.key", "wg-lab.psk.nas", "wg-lab.conf", "wg-lab.conf.prev"} {
				if m := mode(t, e, f); m != 0o600 {
					t.Errorf("%s has mode %o", f, m)
				}
			}
			only(t, e, "wg-lab.key", "wg-lab.psk.nas", "wg-lab.conf", "wg-lab.conf.prev")
		})
	}
}

// privateKey reads the interface's key file.
func privateKey(e *env) string { return strings.TrimSpace(readFile(e.Dir, "wg-lab.key")) }

// holders lists the files in the fake's directory that hold text.
func holders(t *testing.T, e *env, text string) []string {
	t.Helper()
	var names []string
	for _, f := range files(t, e) {
		if strings.Contains(readFile(e.Dir, f), text) {
			names = append(names, f)
		}
	}
	return names
}

// TestNoCopyOfAReplacedKey: once a key is replaced, as by "wglink rotate",
// no file on the node holds the old one. Before, IFACE.conf.prev kept the
// config with the retired private key.
func TestNoCopyOfAReplacedKey(t *testing.T) {
	const psk = "pskpskpskpskpskpskpskpskpskpskpskpskpskpsk0="
	for name, shell := range nodetest.Shells(t) {
		for _, revert := range []time.Duration{0, time.Minute} {
			t.Run(name+"/"+map[bool]string{false: "without a timer", true: "with a timer"}[revert > 0], func(t *testing.T) {
				e := confirmedAt(t, shell, "51819")
				write := func(config []byte) {
					t.Helper()
					if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: config, Revert: revert}); err != nil {
						t.Fatal(err)
					}
					if revert > 0 {
						if err := e.n.Confirm(ctx, "wg-lab"); err != nil {
							t.Fatal(err)
						}
					}
				}
				// A change that replaces no key keeps its .prev.
				write(withPort("51820"))
				if got := portOf(e, "wg-lab.conf.prev"); got != "51819" {
					t.Fatalf(".prev holds port %q", got)
				}

				old := privateKey(e)
				if _, err := e.n.RotateKey(ctx, "wg-lab"); err != nil {
					t.Fatal(err)
				}
				if privateKey(e) == old {
					t.Fatal("the key wasn't replaced")
				}
				// Until the new key is loaded, the config still has the old.
				if got := holders(t, e, old); len(got) == 0 {
					t.Fatal("no file holds the key that is still loaded")
				}
				write(withPort("51820"))
				if got := holders(t, e, old); len(got) > 0 {
					t.Errorf("files that still hold the replaced private key: %v", got)
				}
				only(t, e, "wg-lab.conf", "wg-lab.key")

				// The same for a preshared key that is replaced or dropped.
				if err := e.n.SetPSKs(ctx, "wg-lab", map[string]string{"nas": psk}); err != nil {
					t.Fatal(err)
				}
				write(rendered(true))
				if got := portOf(e, "wg-lab.conf.prev"); got != "51820" {
					t.Errorf("a change that only adds a key: .prev holds port %q", got)
				}
				write(rendered(false))
				if got := holders(t, e, psk); len(got) > 0 {
					t.Errorf("files that still hold the dropped preshared key: %v", got)
				}
				only(t, e, "wg-lab.conf", "wg-lab.key")
			})
		}
		// A change with the new key waits, and a write without a timer
		// settles it: the timer's backup, with the old key, must not
		// become the .prev.
		t.Run(name+"/settled by a write without a timer", func(t *testing.T) {
			e := confirmedAt(t, shell, "51819")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51820")}); err != nil {
				t.Fatal(err)
			}
			old := privateKey(e)
			if _, err := e.n.RotateKey(ctx, "wg-lab"); err != nil {
				t.Fatal(err)
			}
			change(t, e, "51820")
			// The timer would go back to the old key, so until the change
			// is settled the backup holds it, and the .prev from before.
			if got := strings.Join(holders(t, e, old), " "); got != "wg-lab.conf.prev wg-lab.conf.revert" {
				t.Fatalf("while the change waits, the old key is in %q", got)
			}
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51820")}); err != nil {
				t.Fatal(err)
			}
			if got := holders(t, e, old); len(got) > 0 {
				t.Errorf("files that still hold the replaced private key: %v", got)
			}
			only(t, e, "wg-lab.conf", "wg-lab.key")
			if e.Timer("wg-lab") || pendingOf(t, e) != NotPending {
				t.Error("the change still waits")
			}
		})
	}
}

// TestNoCopyOfAKeySpacedByHand: a config wglink wrote can have been edited
// on the node since, and wg reads a key line whatever its spacing, with a
// comment after it and with its name in any case. The check for a replaced
// key saw only lines in the form wglink writes them, so after such an edit
// a rotation kept the old config as IFACE.conf.prev, old key included
// (Stage 2 sign-off, RA-4).
func TestNoCopyOfAKeySpacedByHand(t *testing.T) {
	const psk = "pskpskpskpskpskpskpskpskpskpskpskpskpskpsk0="
	forms := map[string]string{
		"no spaces":       "PrivateKey=%s",
		"lower case":      "privatekey = %s",
		"tabs":            "PrivateKey\t=\t%s",
		"spaces around":   "  PrivateKey = %s  ",
		"a comment after": "PrivateKey = %s # from the old machine",
		"a CR at the end": "PrivateKey =%s\r",
	}
	for name, shell := range nodetest.Shells(t) {
		for how, form := range forms {
			t.Run(name+"/"+how, func(t *testing.T) {
				e := confirmedAt(t, shell, "51819")
				old := privateKey(e)
				// edit writes the key line of the config another way.
				edit := func() {
					t.Helper()
					conf := readFile(e.Dir, "wg-lab.conf")
					edited := strings.Replace(conf, "PrivateKey = "+old, fmt.Sprintf(form, old), 1)
					if edited == conf {
						t.Fatalf("the config has no line for the key:\n%s", wgconf.Public([]byte(conf)))
					}
					e.WriteFile("wg-lab.conf", edited)
				}
				write := func(port string) {
					t.Helper()
					if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort(port)}); err != nil {
						t.Fatal(err)
					}
				}
				// While the key is the same, the copy is kept as before.
				edit()
				write("51820")
				if got := strings.Join(holders(t, e, old), " "); got != "wg-lab.conf wg-lab.conf.prev wg-lab.key" {
					t.Fatalf("with the key still in use, it is in %q", got)
				}

				edit()
				if _, err := e.n.RotateKey(ctx, "wg-lab"); err != nil {
					t.Fatal(err)
				}
				write("51821")
				if got := holders(t, e, old); len(got) > 0 {
					t.Errorf("files that still hold the replaced private key: %v", got)
				}
				only(t, e, "wg-lab.conf", "wg-lab.key")
			})
		}
		t.Run(name+"/a preshared key", func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			if err := e.n.SetPSKs(ctx, "wg-lab", map[string]string{"nas": psk}); err != nil {
				t.Fatal(err)
			}
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true)}); err != nil {
				t.Fatal(err)
			}
			conf := readFile(e.Dir, "wg-lab.conf")
			edited := strings.Replace(conf, "PresharedKey = "+psk, "PresharedKey="+psk, 1)
			if edited == conf {
				t.Fatalf("the config has no line for the preshared key:\n%s", wgconf.Public([]byte(conf)))
			}
			e.WriteFile("wg-lab.conf", edited)
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false)}); err != nil {
				t.Fatal(err)
			}
			if got := holders(t, e, psk); len(got) > 0 {
				t.Errorf("files that still hold the dropped preshared key: %v", got)
			}
			only(t, e, "wg-lab.conf", "wg-lab.key")
		})
	}
}

// TestKeylessDoesntWait: keyless used to read the command's stderr through
// a pipe, and so waited until every program that held the pipe had closed
// it. wg-quick leaves wireguard-go running on a node without the kernel
// module, and with LOG_LEVEL set that one keeps its output.
func TestKeylessDoesntWait(t *testing.T) {
	lib, err := scripts.ReadFile("scripts/lib.sh")
	if err != nil {
		t.Fatal(err)
	}
	for name, shell := range nodetest.Shells(t) {
		t.Run(name+"/keyless", func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			f := nodetest.New(t, shell, 0)
			script := "set -eu\numask 077\nWG_DIR=" + runner.Quote([]string{f.Dir}) + "\nWG_IFACE=wg-lab\n" + string(lib) + `
keyless sh -c 'sleep 20 & echo "it said this" >&2; echo started'
ls -A "$WG_DIR"
echo done
`
			start := time.Now()
			out, err := f.Runner().Run(ctx, []string{"sh", "-c", script}, nil)
			if err != nil || !bytes.Equal(out, []byte("done\n")) {
				t.Errorf("keyless: %q, %v", out, err)
			}
			if took := time.Since(start); took > 10*time.Second {
				t.Errorf("keyless waited %s for a program its command left running", took.Round(time.Second))
			}
		})
		// The same through write.sh, on a node without systemd, where
		// wglink runs wg-quick itself.
		t.Run(name+"/write", func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			e := setup(t, shell, "none")
			e.n.EnsureKey(ctx, "wg-lab")
			e.WriteStub("daemon", "20\n")
			start := time.Now()
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false)}); err != nil {
				t.Errorf("write: %v", err)
			}
			if took := time.Since(start); took > 10*time.Second {
				t.Errorf("the write waited %s for a program wg-quick left running", took.Round(time.Second))
			}
			only(t, e, "wg-lab.conf", "wg-lab.key")
		})
	}
}

// TestNothingKeepsTheErrFile: keyless collects its command's output in
// /etc/wireguard/.IFACE.err and deletes the file afterwards. wireguard-go,
// which wg-quick starts on a node without the kernel module, keeps the
// output it was started with for its log when LOG_LEVEL is set to anything
// but "silent". Before, that was the deleted file: nothing on the node
// listed it, and wireguard-go went on writing to it for as long as the
// interface was up (measured with real wireguard-go, one peer and a
// keepalive of one second: about 20 MiB a day). keyless now runs its
// command without LOG_LEVEL.
func TestNothingKeepsTheErrFile(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		for _, level := range []string{"verbose", "debug", "error", "silent", ""} {
			t.Run(name+"/LOG_LEVEL="+level, func(t *testing.T) {
				nodetest.NeedStubs(t, shell)
				e := setup(t, shell, "none")
				if level != "" {
					e.SetEnv("LOG_LEVEL", level)
				}
				e.n.EnsureKey(ctx, "wg-lab")
				e.WriteStub("wireguard-go", "1\n")
				if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false)}); err != nil {
					t.Fatalf("write: %v", err)
				}
				// The program wg-quick left running says where its
				// output goes.
				var fds string
				for start := time.Now(); fds == "" && time.Since(start) < 10*time.Second; time.Sleep(10 * time.Millisecond) {
					fds = readFile(e.Stub, "wireguard-go.fds")
				}
				if fds != "/dev/null\n/dev/null\n" {
					t.Errorf("the program wg-quick left running has these as its output, want /dev/null twice:\n%s", fds)
				}
				only(t, e, "wg-lab.conf", "wg-lab.key")
			})
		}
	}
}

// capturing keeps what the last script printed.
type capturing struct {
	runner.Runner
	stdout *string
}

func (c capturing) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	out, err := c.Runner.Run(ctx, argv, stdin)
	*c.stdout = string(out)
	return out, err
}

// TestHookOutputIsNotTheScripts: wg-quick runs the hooks of the config on
// the node, and what they print is the node's text. A config can have been
// edited, or taken over. Before, that text went out with the script's own
// lines, where "@kept" made apply report that a link stayed, and a section
// could stand in for the config a write reports back.
func TestHookOutputIsNotTheScripts(t *testing.T) {
	const says = "token-from-a-hook\n@kept\n@loaded forged\n@section config\n|ListenPort = 1\n"
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			e := setup(t, shell, "none")
			var printed string
			e.n.Runner = capturing{e.n.Runner, &printed}
			e.n.EnsureKey(ctx, "wg-lab")
			e.WriteStub("hook-says", says)
			// A start, then a restart: wg-quick up, then down and up.
			for _, port := range []string{"51820", "51821"} {
				pub, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort(port), Mode: wgconf.Restart})
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(printed, "token-from-a-hook") || strings.Contains(printed, "forged") || wgconf.Hash(pub) != wgconf.Hash(withPort(port)) {
					t.Errorf("the write for port %s printed a hook's text:\n%s", port, printed)
				}
			}
			if !strings.Contains(e.Log(), "wg-quick down wg-lab") {
				t.Fatalf("the restart didn't run wg-quick down:\n%s", e.Log())
			}
			kept, err := e.n.Remove(ctx, "wg-lab")
			if err != nil || kept || printed != "@removed\n" {
				t.Errorf("remove: kept %v, %v, printed %q", kept, err, printed)
			}
			if e.Up("wg-lab") {
				t.Error("wg-lab is still up")
			}
		})
	}
}
