package node

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/wgconf"
)

// CF-04, on the node. The lock in the inventory's directory keeps two
// wglink commands apart when they share that directory. Two inventories
// that manage one node don't, and the scripts' files on their way have
// fixed names, so the scripts that change a node take a lock there too:
// flock's, on the config directory (node_lock in lib.sh).

// started starts the script a Node method builds and doesn't wait for it.
type started struct {
	f   *nodetest.Fake
	run *nodetest.Run
}

func (s *started) String() string { return "fake" }

func (s *started) Run(_ context.Context, _ []string, stdin []byte) ([]byte, error) {
	s.run = s.f.Start(stdin)
	return nil, errors.New("started and not waited for")
}

// rotating starts a key rotation for wg-lab and returns once it waits
// inside "wg genkey", with the new key on its way in wg-lab.key.new: a
// script in the middle of a change, which holds the node's lock.
func rotating(t *testing.T, e *env) (*nodetest.Run, *nodetest.Hold) {
	t.Helper()
	hold := e.Hold("wg-genkey")
	s := &started{f: e.Fake}
	Node{Runner: s, Dir: e.Dir, Service: e.n.Service}.RotateKey(ctx, "wg-lab")
	hold.Reached()
	return s.run, hold
}

// needFlock skips a test of the lock itself where the fake's userland has
// no flock: this machine's busybox may be built without the applet.
func needFlock(t *testing.T, e *env) {
	t.Helper()
	if !e.HasFlock() {
		t.Skipf("the %s userland on this machine has no flock", e.Userland)
	}
}

// inUserland is confirmedAt with the tools of the given userland: wg-lab
// up on the given port, nothing waiting.
func inUserland(t *testing.T, shell []string, userland, port string) *env {
	t.Helper()
	nodetest.NeedStubs(t, shell)
	f := nodetest.NewIn(t, shell, 0, userland)
	e := &env{Fake: f, n: Node{Runner: f.Runner(), Dir: f.Dir, Service: "systemd"}}
	e.n.EnsureKey(ctx, "wg-lab")
	if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort(port)}); err != nil {
		t.Fatal(err)
	}
	return e
}

// content reads every file in the fake's config directory.
func content(t *testing.T, e *env) map[string]string {
	t.Helper()
	all := map[string]string{}
	for _, name := range files(t, e) {
		data, err := os.ReadFile(filepath.Join(e.Dir, name))
		if err != nil {
			t.Fatal(err)
		}
		all[name] = string(data)
	}
	return all
}

const lockedMsg = "another wglink run is changing files in"

// changers are the scripts that change a node, each as a second run would
// start it.
var changers = []struct {
	name string
	run  func(n Node) error
}{
	{"write", func(n Node) error {
		_, err := n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51899")})
		return err
	}},
	{"remove", func(n Node) error { _, err := n.Remove(ctx, "wg-lab"); return err }},
	{"key", func(n Node) error { _, _, err := n.EnsureKey(ctx, "wg-lab"); return err }},
	{"rotate", func(n Node) error { _, err := n.RotateKey(ctx, "wg-lab"); return err }},
	{"psk", func(n Node) error {
		return n.SetPSKs(ctx, "wg-lab", map[string]string{"nas": "pskpskpskpskpskpskpskpskpskpskpskpskpskpsk0="})
	}},
	{"confirm", func(n Node) error { return n.Confirm(ctx, "wg-lab") }},
	// The config there is no hub's, so where it runs, it stops at once
	// after the lock (StaleError).
	{"forward", func(n Node) error {
		return n.Forward(ctx, "wg-lab", renderedHub(false), wgconf.Public(renderedHub(false)))
	}},
}

// TestOneScriptAtATimeOnANode: while one script is in the middle of a
// change, a second one, as from another inventory that manages this node,
// changes nothing and says why. Before, it ran, and the two shared the
// names of the files they had on their way: here the second run would
// delete the first one's wg-lab.key.new, whichever script it was, in its
// cleanup or before it wrote its own.
func TestOneScriptAtATimeOnANode(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		for _, userland := range nodetest.Userlands() {
			t.Run(name+"/"+userland, func(t *testing.T) {
				e := inUserland(t, shell, userland, "51820")
				needFlock(t, e)
				// A change waits for its confirmation, so that a
				// confirmation has something to do.
				change(t, e, "51821")
				first, hold := rotating(t, e)
				before, log := content(t, e), e.Log()
				if _, ok := before["wg-lab.key.new"]; !ok {
					t.Fatalf("the first script has no key on its way: %v", files(t, e))
				}
				e.LockWait(0)
				for _, c := range changers {
					err := within(t, 30*time.Second, c.name, func() error { return c.run(e.n) })
					if err == nil || !strings.Contains(err.Error(), lockedMsg) {
						t.Errorf("%s while another script changes the node: %v", c.name, err)
					}
					if now := content(t, e); !maps.Equal(now, before) {
						t.Errorf("%s changed files while another script held the lock:\nbefore %v\nafter  %v", c.name, names(before), names(now))
					}
					if ran := strings.TrimPrefix(e.Log(), log); ran != "" {
						t.Errorf("%s ran commands while another script held the lock:\n%s", c.name, ran)
					}
				}
				// Scripts that only read don't wait for anyone.
				if f, err := e.n.Probe(ctx, []string{"wg-lab"}); err != nil || f.Ifaces["wg-lab"] == nil {
					t.Errorf("probe while a script changes the node: %v", err)
				}
				if _, err := e.n.Status(ctx, []string{"wg-lab"}, nil); err != nil {
					t.Errorf("status while a script changes the node: %v", err)
				}
				// The first script was not disturbed, and once it is done
				// the node takes the next one.
				hold.Release()
				if _, stderr, status := first.Wait(); status != 0 {
					t.Fatalf("the first script failed (%d): %s", status, stderr)
				}
				if err := e.n.Confirm(ctx, "wg-lab"); err != nil {
					t.Errorf("confirm once the first script was done: %v", err)
				}
				if port := portOf(e, "wg-lab.conf"); port != "51821" {
					t.Errorf("the config listens on %s, want the confirmed change's 51821", port)
				}
			})
		}
	}
}

// within runs fn and returns its error, or fails the test if fn takes
// longer than d: a script that a node lock should have stopped at once,
// and that went on instead, can wait for ever at a hold that the first
// script's test releases only later (Stage 3 sign-off, suggestion 5).
func within(t *testing.T, d time.Duration, what string, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		t.Fatalf("%s didn't end within %s while another script held the node's lock: the lock didn't keep it out", what, d)
		return nil
	}
}

func names(files map[string]string) []string {
	var out []string
	for name := range files {
		out = append(out, name)
	}
	return out
}

// TestAScriptWaitsForTheLock: a second script waits for the first one for
// a while, so that two commands which meet on a node by chance both get
// done. It changes nothing while it waits, and goes on when the first is
// done.
func TestAScriptWaitsForTheLock(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			needFlock(t, e)
			first, hold := rotating(t, e)
			e.LockWait(120)
			second := &started{f: e.Fake}
			Node{Runner: second, Dir: e.Dir, Service: "systemd"}.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51821")})
			done := make(chan int, 1)
			var said string
			go func() {
				_, stderr, status := second.run.Wait()
				said = stderr
				done <- status
			}()
			select {
			case status := <-done:
				t.Fatalf("the second script ended (%d) while the first held the lock: %s", status, said)
			case <-time.After(1500 * time.Millisecond):
			}
			if port := portOf(e, "wg-lab.conf"); port != "51820" {
				t.Errorf("the second script wrote its config (port %s) while the first held the lock", port)
			}
			hold.Release()
			if _, stderr, status := first.Wait(); status != 0 {
				t.Fatalf("the first script failed (%d): %s", status, stderr)
			}
			select {
			case status := <-done:
				if status != 0 {
					t.Errorf("the second script failed (%d) once the lock was free: %s", status, said)
				}
			case <-time.After(60 * time.Second):
				t.Fatal("the second script didn't go on once the lock was free")
			}
			if port := portOf(e, "wg-lab.conf"); port != "51821" {
				t.Errorf("the config listens on %s, want the second script's 51821", port)
			}
		})
	}
}

// TestTheWaitForTheLockEnds: a script doesn't wait for ever. It asks once
// a second for WG_LOCK_WAIT seconds, then stops.
func TestTheWaitForTheLockEnds(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			// A flock that always finds the lock taken, and counts.
			e.SetTool("flock", "#!/bin/sh\necho \"$*\" >> \"$STUB/flock-calls\"\nexit 1\n")
			e.LockWait(2)
			within, cancel := context.WithTimeout(ctx, time.Minute)
			defer cancel()
			start := time.Now()
			_, err := e.n.Write(within, Write{Iface: "wg-lab", Config: withPort("51821")})
			if err == nil || !strings.Contains(err.Error(), lockedMsg) {
				t.Fatalf("a write that never got the lock: %v", err)
			}
			if took := time.Since(start); took < 2*time.Second {
				t.Errorf("the write gave up after %s, want it to wait its 2 seconds", took.Round(time.Millisecond))
			}
			if calls := readFile(e.Stub, "flock-calls"); calls != "-n 9\n-n 9\n-n 9\n" {
				t.Errorf("flock was asked:\n%swant three times, without waiting, for descriptor 9", calls)
			}
			if port := portOf(e, "wg-lab.conf"); port != "51820" {
				t.Errorf("the write went ahead without the lock: port %s", port)
			}
		})
	}
}

// TestAKilledScriptLeavesNothingLocked: the lock goes with the script's
// processes, however they end, so a script that is killed doesn't keep the
// next one out. A lock made of a file or a directory would stay.
func TestAKilledScriptLeavesNothingLocked(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGKILL} {
			t.Run(name+"/"+sig.String(), func(t *testing.T) {
				e := confirmedAt(t, shell, "51820")
				needFlock(t, e)
				e.LockWait(0)
				first, hold := rotating(t, e)
				first.Signal(sig)
				if sig == syscall.SIGKILL {
					// The shell is gone at once. "wg genkey", which it
					// started, still runs, so the change is still going on
					// and the lock is still held.
					for start := time.Now(); !first.Ended(); time.Sleep(5 * time.Millisecond) {
						if time.Since(start) > 20*time.Second {
							t.Fatal("the shell outlived SIGKILL")
						}
					}
					if _, err := e.n.RotateKey(ctx, "wg-lab"); err == nil || !strings.Contains(err.Error(), lockedMsg) {
						t.Errorf("a rotation while the killed script's command still ran: %v", err)
					}
					hold.Release()
					first.Wait()
				} else {
					// A shell acts on a signal once the command it waits
					// for is done.
					hold.Release()
					if _, _, status := first.Wait(); status == 0 {
						t.Error("the script that got the signal reported success")
					}
				}
				// The killed shell's command ends a moment after the hold
				// lets it go.
				var err error
				for start := time.Now(); time.Since(start) < 20*time.Second; time.Sleep(20 * time.Millisecond) {
					if _, err = e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51821")}); err == nil {
						break
					}
				}
				if err != nil {
					t.Errorf("a write after the script was killed: %v", err)
				}
			})
		}
	}
}

// TestALeftOverProgramDoesNotKeepTheLock: on a node without the kernel
// module, wg-quick leaves wireguard-go running, and a hook can leave any
// program. Those start without the lock's descriptor; with it, such a
// program would keep the lock for as long as it runs, and no wglink script
// could change the node again.
func TestALeftOverProgramDoesNotKeepTheLock(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			e := setup(t, shell, "none")
			needFlock(t, e)
			e.LockWait(0)
			e.n.EnsureKey(ctx, "wg-lab")
			// wg-quick up leaves a program that runs for 30 seconds.
			e.WriteStub("daemon", "30\n")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51820")}); err != nil {
				t.Fatal(err)
			}
			for _, c := range changers[2:5] {
				if err := c.run(e.n); err != nil {
					t.Errorf("%s after wg-quick left a program running: %v", c.name, err)
				}
			}
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51821")}); err != nil {
				t.Errorf("a write after wg-quick left a program running: %v", err)
			}
			if _, err := e.n.Remove(ctx, "wg-lab"); err != nil {
				t.Errorf("a removal after wg-quick left a program running: %v", err)
			}
		})
	}
}

// TestTheRevertTimerTakesNoLock: the script that undoes an unconfirmed
// change runs even while a wglink script holds the lock, as one that hangs
// would: it is what puts the node back when wglink can't reach it.
func TestTheRevertTimerTakesNoLock(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			needFlock(t, e)
			change(t, e, "51821")
			first, hold := rotating(t, e)
			e.FireRevert("wg-lab")
			if port := portOf(e, "wg-lab.conf"); port != "51820" {
				t.Errorf("after the timer ran out the config listens on %s, want 51820 back", port)
			}
			hold.Release()
			if _, stderr, status := first.Wait(); status != 0 {
				t.Errorf("the script that held the lock failed (%d): %s", status, stderr)
			}
		})
	}
}

// TestANodeWithoutFlock: without flock nothing is locked and the scripts
// work as they did, also two at once. Of two key rotations that meet, one
// then fails, and the key the other reported is the one the node holds.
func TestANodeWithoutFlock(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			e := setup(t, shell, "systemd")
			e.Hide("flock")
			if e.HasFlock() {
				t.Fatal("the fake still has flock")
			}
			e.LockWait(0)
			e.n.EnsureKey(ctx, "wg-lab")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51820")}); err != nil {
				t.Fatal(err)
			}
			first, hold := rotating(t, e)
			// The second run comes through a fake of its own that has the
			// first one's config directory: the same node, without the
			// hold, and with keys of its own.
			other := nodetest.New(t, shell, 100)
			other.Hide("flock")
			second, err := Node{Runner: other.Runner(), Dir: e.Dir, Service: "systemd"}.RotateKey(ctx, "wg-lab")
			if err != nil {
				t.Fatalf("a rotation beside another on a node without flock: %v", err)
			}
			hold.Release()
			if stdout, _, status := first.Wait(); status == 0 {
				t.Errorf("the rotation whose new key the other one deleted reported success:\n%s", stdout)
			}
			if pub, _, err := e.n.EnsureKey(ctx, "wg-lab"); err != nil || pub != second {
				t.Errorf("the node's key is %s (%v), want the one the second rotation reported, %s", pub, err, second)
			}
			only(t, e, "wg-lab.conf", "wg-lab.conf.prev", "wg-lab.key")
		})
	}
}

// TestAFlockThatCannotLock: flock can say that it can't lock the
// directory at all: util-linux's with a status other than 1, as on a
// filesystem without locks for directories, and busybox's with a status
// of 1, the one it gives for a lock that is held, and a message, which it
// prints only for an error (Stage 3 sign-off, suggestion 1). The node is
// then one without a lock, not one that is busy for ever.
func TestAFlockThatCannotLock(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		for _, flock := range []struct{ name, script string }{
			{"util-linux", "#!/bin/sh\necho 'flock: 9: Bad file descriptor' >&2\nexit 65\n"},
			{"busybox", "#!/bin/sh\necho 'flock: Bad file descriptor' >&2\nexit 1\n"},
		} {
			t.Run(name+"/"+flock.name, func(t *testing.T) {
				e := confirmedAt(t, shell, "51820")
				e.SetTool("flock", flock.script)
				e.LockWait(0)
				for _, c := range changers {
					if c.name == "confirm" {
						change(t, e, "51821")
					}
					if c.name == "remove" {
						continue
					}
					err := c.run(e.n)
					if stale := (*StaleError)(nil); c.name == "forward" && errors.As(err, &stale) {
						err = nil // past the lock, at the check of the config
					}
					if err != nil {
						t.Errorf("%s where flock can't lock: %v", c.name, err)
					}
				}
				if _, err := e.n.Remove(ctx, "wg-lab"); err != nil {
					t.Errorf("remove where flock can't lock: %v", err)
				}
			})
		}
	}
}

// TestAFlockThatSaysNothingIsHeld: a status of 1 with nothing on standard
// error is a lock that another script holds, from util-linux's flock and
// busybox's alike, and the script changes nothing.
func TestAFlockThatSaysNothingIsHeld(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			change(t, e, "51821")
			e.SetTool("flock", "#!/bin/sh\nexit 1\n")
			e.LockWait(0)
			before := content(t, e)
			for _, c := range changers {
				if err := c.run(e.n); err == nil || !strings.Contains(err.Error(), lockedMsg) {
					t.Errorf("%s where flock says the lock is held: %v", c.name, err)
				}
			}
			if now := content(t, e); !maps.Equal(now, before) {
				t.Errorf("files changed: %v, before %v", names(now), names(before))
			}
		})
	}
}

// TestAWriteThatCreates: a write that wglink planned for a node without a
// config is made only if the node still has none. A config that came in
// between is one the plan never saw: wglink plans whether it may replace a
// config that isn't its inventory's own (--adopt, and its state file), and
// about this one it never asked. Before, the write replaced a config with
// wglink's marker without a word, and with --adopt, which holds for the
// whole run, any config.
func TestAWriteThatCreates(t *testing.T) {
	const theirs = "# Managed by wglink (network lab). Edits here are replaced on the next apply.\n[Interface]\nAddress = 10.50.0.1/24\nListenPort = 51999\n"
	appeared := "is on this node now and wasn't when wglink planned to create wg-lab"
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			e := setup(t, shell, "systemd")
			e.n.EnsureKey(ctx, "wg-lab")
			for _, c := range []struct {
				what, conf string
				adopt      bool
			}{
				{"another inventory's config", theirs, false},
				{"another inventory's config, with --adopt", theirs, true},
				{"someone's own config, with --adopt", "[Interface]\nListenPort = 51999\nPrivateKey = x\n", true},
			} {
				e.WriteFile("wg-lab.conf", c.conf)
				before, log := content(t, e), e.Log()
				_, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51820"), New: true, Adopt: c.adopt, Revert: time.Minute})
				if err == nil || !strings.Contains(err.Error(), appeared) || !strings.Contains(err.Error(), "plan again") {
					t.Errorf("%s came after the plan: the write said %v", c.what, err)
				}
				// wglink can tell this refusal from any other failure.
				var stale *StaleError
				if !errors.As(err, &stale) {
					t.Errorf("%s came after the plan: the error is a %T, want a *StaleError", c.what, err)
				}
				if now := content(t, e); !maps.Equal(now, before) {
					t.Errorf("%s came after the plan, and the write changed files: %v, before %v", c.what, names(now), names(before))
				}
				// It checked the key, which changes nothing, and that is all.
				if ran := strings.TrimPrefix(e.Log(), log); ran != "wg pubkey\n" {
					t.Errorf("%s came after the plan, and the write ran:\n%s", c.what, ran)
				}
				if e.Timer("wg-lab") {
					t.Errorf("%s came after the plan, and the write set a timer", c.what)
				}
			}
			// With no config there, as planned, it creates one; a link
			// that leads nowhere is no config, to the probe either.
			os.Remove(filepath.Join(e.Dir, "wg-lab.conf"))
			if err := os.Symlink(filepath.Join(e.Dir, "gone"), filepath.Join(e.Dir, "wg-lab.conf")); err != nil {
				t.Fatal(err)
			}
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51820"), New: true}); err != nil {
				t.Fatalf("a write that creates, on a node without a config: %v", err)
			}
			if port := portOf(e, "wg-lab.conf"); port != "51820" {
				t.Errorf("the new config listens on %q", port)
			}
			// A write over another config than the one planned from is
			// refused the same way; any other failure is not.
			var stale *StaleError
			_, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51820"), Mode: wgconf.Live, Have: wgconf.Public(withPort("51777"))})
			if !errors.As(err, &stale) {
				t.Errorf("a live write over another config than planned: %T %v, want a *StaleError", err, err)
			}
			e.WriteFile("wg-lab.key", "not a key\n")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51821")}); err == nil || errors.As(err, &stale) {
				t.Errorf("a write that failed for another reason: %T %v", err, err)
			}
			e.n.RotateKey(ctx, "wg-lab")
			// The caller can't ask for both: refused before anything runs
			// on the node. (The node would refuse such a write too, as
			// stale, since it has a config; that is not this check.)
			log := e.Log()
			for what, w := range map[string]Write{
				"a write both for a node without a config and over one": {Iface: "wg-lab", Config: withPort("51821"), New: true, Have: withPort("51820")},
				"a live write for a node without a config":              {Iface: "wg-lab", Config: withPort("51821"), New: true, Mode: wgconf.Live},
			} {
				if _, err := e.n.Write(ctx, w); err == nil || !strings.Contains(err.Error(), "a write can't be both for a node without a config and over one") {
					t.Errorf("%s: %v", what, err)
				}
			}
			if ran := strings.TrimPrefix(e.Log(), log); ran != "" {
				t.Errorf("writes the caller can't ask for ran on the node:\n%s", ran)
			}
		})
	}
}
