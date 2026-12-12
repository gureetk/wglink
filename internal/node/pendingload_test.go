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

// F-03 of the final check: a change that waits for its confirmation is
// settled live only if its config was loaded. write.sh notes the load in
// the change's pending file once the load is done, and the probe reports
// it; a change that a kill -9 cut off between putting the config in place
// and loading it isn't noted, and the plan restarts the interface instead.

// loadOf probes the fake for wg-lab and returns what it says of a change
// that waits: whether one does, and whether its config was loaded.
func loadOf(t *testing.T, e *env) (Pending, PendingLoad) {
	t.Helper()
	f, err := e.n.Probe(ctx, []string{"wg-lab"})
	if err != nil {
		t.Fatal(err)
	}
	i := f.Ifaces["wg-lab"]
	return i.Pending, i.PendingLoad
}

// liveChange is rendered(false) on the given port with another endpoint
// for its peer, which wg syncconf loads.
func liveChange(port string) []byte {
	return bytes.Replace(withPort(port), []byte("Endpoint = nas.lan:51820"), []byte("Endpoint = nas.lan:51829"), 1)
}

// cutWrite writes wg-lab with a timer, and the write is killed outright at
// point (nodetest.KillAt): it must fail with its timer set, with its
// config in place, which holds the line mark.
func cutWrite(t *testing.T, e *env, point, mark string, w Write) {
	t.Helper()
	w.Iface, w.Revert = "wg-lab", time.Minute
	logged := len(e.Log())
	e.KillAt(point)
	_, err := e.n.Write(ctx, w)
	var armed *ArmedError
	if err == nil || !errors.As(err, &armed) {
		t.Fatalf("write killed at %s: %v, want an ArmedError", point, err)
	}
	if _, err := os.Stat(filepath.Join(e.Stub, "kill-at")); err == nil {
		os.Remove(filepath.Join(e.Stub, "kill-at"))
		t.Fatalf("the write never got to %s:\n%s", point, e.Log()[logged:])
	}
	if !e.Timer("wg-lab") {
		t.Fatalf("the write killed at %s left no timer", point)
	}
	if !strings.Contains(readFile(e.Dir, "wg-lab.conf"), mark+"\n") {
		t.Fatalf("the write killed at %s didn't put its config in place", point)
	}
}

// TestWriteNotesTheLoad: a write with a timer notes in the pending file
// that its config is loaded once the load is done, and only then; the
// probe says so, under each shell.
func TestWriteNotesTheLoad(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			expect := func(when string, wantPending Pending, wantLoad PendingLoad) {
				t.Helper()
				if p, l := loadOf(t, e); p != wantPending || l != wantLoad {
					t.Errorf("%s: pending %v, load %v; want %v, %v", when, p, l, wantPending, wantLoad)
				}
			}
			confirm := func() {
				t.Helper()
				if err := e.n.Confirm(ctx, "wg-lab"); err != nil {
					t.Fatal(err)
				}
				expect("after the confirmation", NotPending, NotLoaded)
			}

			// A restart that was loaded, and nothing confirmed it.
			change(t, e, "51821")
			expect("a restart, loaded", PendingArmed, Loaded)
			confirm()

			// Killed between putting the config in place and the restart:
			// the interface still runs the config from before.
			cutWrite(t, e, "restart", "ListenPort = 51822", Write{Config: withPort("51822"), Mode: wgconf.Restart})
			if link := e.Link("wg-lab"); !strings.Contains(link, "ListenPort = 51821\n") {
				t.Errorf("the killed write restarted the interface: %q", link)
			}
			expect("a restart killed before it", PendingArmed, NotLoaded)
			// What the kill left is as wglink makes its files: the user's,
			// 0600, and no key in it.
			fi, err := os.Stat(filepath.Join(e.Dir, ".wg-lab.pending"))
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("the pending file: %v, %v", fi, err)
			}
			if k := kinds(readFile(e.Dir, ".wg-lab.pending")); k != "no key" {
				t.Errorf("the pending file holds %s", k)
			}
			// The next write, killed at the same point, takes the change
			// over and doesn't note it either; one that loads does.
			cutWrite(t, e, "restart", "ListenPort = 51823", Write{Config: withPort("51823"), Mode: wgconf.Restart})
			expect("a second restart killed before it", PendingArmed, NotLoaded)
			change(t, e, "51824")
			expect("a write that loads the waiting change", PendingArmed, Loaded)
			confirm()

			// Killed once the restart is done and before the write noted
			// it: read as not loaded, which costs one more restart.
			cutWrite(t, e, "restarted", "ListenPort = 51825", Write{Config: withPort("51825"), Mode: wgconf.Restart})
			if link := e.Link("wg-lab"); !strings.Contains(link, "ListenPort = 51825\n") {
				t.Errorf("the write killed after the restart didn't restart the interface: %q", link)
			}
			expect("a restart killed after it", PendingArmed, NotLoaded)
			change(t, e, "51825")
			confirm()

			// A live change, killed before wg syncconf: not loaded, and a
			// live load brings the interface to it.
			cutWrite(t, e, "syncconf", "Endpoint = nas.lan:51829", Write{Config: liveChange("51825"), Mode: wgconf.Live})
			expect("a live change killed before its load", PendingArmed, LoadsLive)
			// The same change loaded.
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: liveChange("51825"), Mode: wgconf.Live, Revert: time.Minute}); err != nil {
				t.Fatal(err)
			}
			expect("a live change, loaded", PendingArmed, Loaded)
			// A restart over a live change that waits: not live any more.
			cutWrite(t, e, "restart", "ListenPort = 51826", Write{Config: withPort("51826"), Mode: wgconf.Restart})
			expect("a restart killed before it, over a live change", PendingArmed, NotLoaded)

			// The timer lost, as after a reboot: still not loaded.
			e.LoseTimer("wg-lab")
			expect("the timer lost", PendingStale, NotLoaded)
			change(t, e, "51826")
			confirm()
			if left := leftovers(e); len(left) > 0 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}

// TestProbeReadsThePendingFile: the probe reads the pending file as
// anything could be in it. Only a line "@loaded", or else "@live", counts,
// and only in .IFACE.pending itself: a file an older wglink wrote, which
// lists peers alone, an empty one and anything else read as not loaded.
// Nothing of the file but those two words leaves the node.
func TestProbeReadsThePendingFile(t *testing.T) {
	const secret = "SECRET-FROM-THE-FILE"
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			change(t, e, "51821")
			pending := filepath.Join(e.Dir, ".wg-lab.pending")
			for _, c := range []struct {
				name, content string
				want          PendingLoad
			}{
				{"loaded", "@loaded\n", Loaded},
				{"peers, live and loaded", "nas\npi\n@live\n@loaded\n", Loaded},
				{"loaded after an empty line", "\n@loaded\n", Loaded},
				{"loaded without a newline", "nas\n@loaded", Loaded},
				{"live", "@live\n", LoadsLive},
				{"peers and live", "\npi\n@live\n", LoadsLive},
				{"an older wglink's, no peers", "\n", NotLoaded},
				{"an older wglink's, peers", "nas\npi\n", NotLoaded},
				{"empty", "", NotLoaded},
				{"a peer named loaded", "loaded\nlive\n", NotLoaded},
				{"a space after", "@loaded \n@live \n", NotLoaded},
				{"a space before", " @loaded\n\t@live\n", NotLoaded},
				{"capitals", "@LOADED\n@Live\n", NotLoaded},
				{"a CR", "@loaded\r\n@live\r\n", NotLoaded},
				{"longer", "@loadedx\n@lived\n@loaded-not\n", NotLoaded},
				{"inside a line", "x@loaded\n" + secret + " @live\n", NotLoaded},
				{"shorter", "@load\n@liv\n", NotLoaded},
				{"the probe's own line", "@pendingload loaded\n", NotLoaded},
				{"NUL", "\x00@loaded\n@loaded\x00\n", NotLoaded},
				{"escapes", "\x1b[2J@loaded\n" + secret + "\x1b]0;x\x07\n", NotLoaded},
				{"invalid UTF-8", "\xff\xfe@loaded\n", NotLoaded},
			} {
				t.Run(c.name, func(t *testing.T) {
					if err := os.WriteFile(pending, []byte(c.content), 0o600); err != nil {
						t.Fatal(err)
					}
					out, err := e.n.run(ctx, "probe", map[string]string{"WG_IFACES": "wg-lab"})
					if err != nil {
						t.Fatal(err)
					}
					if bytes.Contains(out, []byte(secret)) {
						t.Errorf("the probe sent the file's text:\n%s", out)
					}
					var lines []string
					for _, line := range strings.Split(string(out), "\n") {
						if strings.HasPrefix(line, "@pendingload") {
							lines = append(lines, line)
						}
					}
					want := map[PendingLoad][]string{Loaded: {"@pendingload loaded"}, LoadsLive: {"@pendingload live"}}[c.want]
					if strings.Join(lines, "|") != strings.Join(want, "|") {
						t.Errorf("the probe said %q, want %q", lines, want)
					}
					f, err := parseProbe(out)
					if err != nil {
						t.Fatal(err)
					}
					if i := f.Ifaces["wg-lab"]; i.Pending != PendingArmed || i.PendingLoad != c.want {
						t.Errorf("pending %v, load %v; want armed, %v", i.Pending, i.PendingLoad, c.want)
					}
				})
			}

			// The word counts only in .IFACE.pending: a write or a removal
			// holds the change as .rearming, the timer's script as
			// .reverting, and the config there may be about to change.
			os.WriteFile(pending, []byte("@loaded\n"), 0o600)
			for _, held := range []string{".wg-lab.rearming", ".wg-lab.reverting"} {
				if err := os.Rename(pending, filepath.Join(e.Dir, held)); err != nil {
					t.Fatal(err)
				}
				if p, l := loadOf(t, e); p != PendingArmed || l != NotLoaded {
					t.Errorf("with %s saying loaded: pending %v, load %v; want armed, not loaded", held, p, l)
				}
				if err := os.Rename(filepath.Join(e.Dir, held), pending); err != nil {
					t.Fatal(err)
				}
			}
			// Not a regular file.
			os.Remove(pending)
			if err := os.Mkdir(pending, 0o700); err != nil {
				t.Fatal(err)
			}
			if p, l := loadOf(t, e); p != PendingArmed || l != NotLoaded {
				t.Errorf("with a directory for a pending file: pending %v, load %v", p, l)
			}
			os.Remove(pending)
			// Without a change that waits, nothing is said.
			e.LoseTimer("wg-lab")
			if p, l := loadOf(t, e); p != NotPending || l != NotLoaded {
				t.Errorf("without a pending file: pending %v, load %v", p, l)
			}
		})
	}
}

// TestParsePendingLoad: what wglink makes of "@pendingload". Only the two
// words count; anything else, which a node with another wglink or a node
// that lies might send, reads as not loaded, for which the plan restarts.
func TestParsePendingLoad(t *testing.T) {
	cases := map[string]PendingLoad{
		"loaded": Loaded, "live": LoadsLive,
		"": NotLoaded, "Loaded": NotLoaded, "LIVE": NotLoaded, "loaded ": NotLoaded, " loaded": NotLoaded,
		"loaded live": NotLoaded, "loaded\r": NotLoaded, "armed": NotLoaded, "stale": NotLoaded,
		"not loaded": NotLoaded, "1": NotLoaded, "lo\x00aded": NotLoaded,
	}
	for _, h := range nodetest.Hostile {
		cases[h.Text] = NotLoaded
		cases["loaded"+h.Text] = NotLoaded
	}
	for arg, want := range cases {
		f, err := parseProbe([]byte("@probe 1\n@iface wg-lab\n@pending armed\n@pendingload " + arg + "\n@end\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := f.Ifaces["wg-lab"].PendingLoad; got != want {
			t.Errorf("@pendingload %q = %v, want %v", arg, got, want)
		}
	}
	for probe, want := range map[string]PendingLoad{
		// Without the line.
		"@iface wg-lab\n@pending armed\n": NotLoaded,
		"@iface wg-lab\n":                 NotLoaded,
		// The last line counts, so one that isn't a word takes the mark away.
		"@iface wg-lab\n@pending armed\n@pendingload loaded\n@pendingload what\n": NotLoaded,
		"@iface wg-lab\n@pending armed\n@pendingload what\n@pendingload loaded\n": Loaded,
		// Before any interface: nobody's.
		"@pendingload loaded\n@iface wg-lab\n@pending armed\n": NotLoaded,
	} {
		f, err := parseProbe([]byte("@probe 1\n" + probe + "@end\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := f.Ifaces["wg-lab"].PendingLoad; got != want {
			t.Errorf("%q: %v, want %v", probe, got, want)
		}
	}
}

// TestNoteAfterTheTimer: the note never makes a pending file. A write that
// gets to its note after the timer's script has taken its change and
// undone it, as when the write is held up for longer than the timer runs,
// leaves nothing that says a change waits: the note goes to the file the
// script took, which the script deleted. A note written to the pending
// file by its name would make one, and the next plan would settle a change
// that no longer exists.
func TestNoteAfterTheTimer(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := confirmedAt(t, shell, "51820")
			hold := e.Hold("wg-syncconf")
			done := make(chan error, 1)
			go func() {
				_, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: liveChange("51820"), Mode: wgconf.Live, Revert: time.Minute})
				done <- err
			}()
			hold.Reached()
			e.FireRevert("wg-lab")
			hold.Release()
			<-done
			if _, err := os.Stat(filepath.Join(e.Dir, ".wg-lab.pending")); err == nil {
				t.Errorf("a pending file is left, which says: %q", readFile(e.Dir, ".wg-lab.pending"))
			}
			if p, l := loadOf(t, e); p != NotPending || l != NotLoaded {
				t.Errorf("pending %v, load %v; want none", p, l)
			}
			if left := leftovers(e); len(left) > 0 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}

// fdsWgQuick stands in for wg-quick on a fake node and notes, for each call
// a script makes (not systemd's, which the fake's systemctl makes with
// STUB_QUIET set), which of descriptors 8 and 9 it has and which the
// script that started it has: keyless starts it with exec, so the script
// is its parent. Then the fake's own wg-quick does the work.
const fdsWgQuick = `#!/bin/sh
if [ -z "$STUB_QUIET" ]; then
	own= parent=
	for fd in 8 9; do
		if [ -L "/proc/$$/fd/$fd" ]; then own="$own $fd"; fi
		if [ -L "/proc/$PPID/fd/$fd" ]; then parent="$parent $fd"; fi
	done
	echo "$1 own:$own parent:$parent" >>"$STUB/wg-quick.fds"
fi
exec wg-quick.wrapped "$@"
`

// TestKeylessClosesTheDescriptors: a program that keyless starts has
// neither descriptor 8, which write.sh holds open on the pending file of a
// change from arm_revert to note_loaded, nor 9, which holds the node's
// lock. wg-quick can leave wireguard-go running, which would keep both
// for as long as it runs. Here keyless runs "wg-quick down" while 8 is
// open: a write with a timer, under systemd, to an interface that is up
// while its unit isn't, as after a "wg-quick up" by hand.
func TestKeylessClosesTheDescriptors(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubbedIP(t, shell)
			e := setup(t, shell, "none")
			e.WrapTool("wg-quick", fdsWgQuick)
			if _, _, err := e.n.EnsureKey(ctx, "wg-lab"); err != nil {
				t.Fatal(err)
			}
			// Started without systemd: up, with its unit inactive.
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51820")}); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(e.Stub, "wg-quick.fds")); err != nil {
				t.Fatal(err)
			}
			n := Node{Runner: e.Runner(), Dir: e.Dir, Service: "systemd"}
			if _, err := n.Write(ctx, Write{Iface: "wg-lab", Config: withPort("51821"), Revert: time.Minute}); err != nil {
				t.Fatal(err)
			}
			got := strings.TrimSpace(readFile(e.Stub, "wg-quick.fds"))
			down, ok := strings.CutPrefix(got, "down own:")
			if !ok || strings.Contains(got, "\n") {
				t.Fatalf("wg-quick ran as %q, want down once", got)
			}
			own, parent, _ := strings.Cut(down, " parent:")
			if !strings.Contains(parent, "8") {
				t.Fatalf("the write didn't hold descriptor 8 open while keyless ran wg-quick (%q), so this tests nothing", got)
			}
			if own != "" {
				t.Errorf("wg-quick, started by keyless, has descriptors%s", own)
			}
		})
	}
}
