package node

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gureetk/wglink/internal/knownfail"
	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/wgconf"
)

// Red tests for CF-14: the node layer accepts interface names that its own
// file names, scripts and systemd units can't take. Each runs under
// knownfail until Stage 1 (decision D1).

// d1Refused are names today's pattern accepts and D1 refuses for anything
// wglink creates.
var d1Refused = []string{"-x", "_x", ".", "..", "a.b", "wg0.psk", "wg9.service", "a+b", "a=b", "all", "default", "interfaces"}

// footprint is what a call can leave on a fake for iface: the stub log,
// the stubs' state files, and the files for iface in its config directory.
func footprint(f *nodetest.Fake, iface string) string {
	var b strings.Builder
	b.WriteString(f.Log())
	filepath.WalkDir(f.Stub, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && path != filepath.Join(f.Stub, "log") {
			b.WriteString("\nstub state " + strings.TrimPrefix(path, f.Stub))
		}
		return nil
	})
	entries, _ := os.ReadDir(f.Dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), iface+".") || strings.HasPrefix(e.Name(), "."+iface+".") {
			data, _ := os.ReadFile(filepath.Join(f.Dir, e.Name()))
			fmt.Fprintf(&b, "\nfile %s %x", e.Name(), sha256.Sum256(data))
		}
	}
	return b.String()
}

// refuse runs call, which should refuse iface, and reports whether it
// returned an error. A refusal means nothing ran on the node: no stub was
// called, and no file for iface was added, changed or removed. An error
// after something did run is not a refusal (a broken stub, or a script
// that choked on the name), and fails t.
func refuse(t testing.TB, f *nodetest.Fake, iface, what string, call func() error) bool {
	t.Helper()
	before := footprint(f, iface)
	err := call()
	if err == nil {
		return false
	}
	if after := footprint(f, iface); after != before {
		t.Errorf("%s for %q failed after running on the node, so it wasn't a refusal: %v\nbefore:\n%s\nafter:\n%s", what, iface, err, before, after)
	}
	return true
}

// TestCreatingRefusesNames: every call that creates or changes something
// for a name, EnsureKey, Write, SetPSKs and Confirm, must refuse names
// outside D1 before anything runs on the node. Probe, Status and Remove
// are on the other side: see TestProbeAndRemoveNames.
func TestCreatingRefusesNames(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	for _, iface := range d1Refused {
		t.Run(iface, func(t *testing.T) {
			want := knownfail.Message("EnsureKey made a key for", "Write installed a config for", "SetPSKs stored preshared keys for", "Confirm ran for")
			knownfail.Run(t, "CF-14", 1, want, func(t testing.TB) {
				f := nodetest.New(t, shell, 0)
				n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
				if !refuse(t, f, iface, "EnsureKey", func() error { _, _, err := n.EnsureKey(ctx, iface); return err }) {
					t.Errorf("EnsureKey made a key for %q", iface)
				}
				// Each later call finds the node as if the calls before it
				// had worked: a key made some other way, and a change with
				// a revert timer armed. Each must still refuse.
				f.WriteFile(iface+".key", "priv00000000000000000000000000000000000001A=\n")
				if !refuse(t, f, iface, "Write", func() error {
					_, err := n.Write(ctx, Write{Iface: iface, Config: rendered(false)})
					return err
				}) {
					t.Errorf("Write installed a config for %q", iface)
				}
				if !refuse(t, f, iface, "SetPSKs", func() error { return n.SetPSKs(ctx, iface, map[string]string{"nas": keyB}) }) {
					t.Errorf("SetPSKs stored preshared keys for %q", iface)
				}
				f.WriteFile("."+iface+".revert", "#!/bin/sh\n")
				if !refuse(t, f, iface, "Confirm", func() error { return n.Confirm(ctx, iface) }) {
					t.Errorf("Confirm ran for %q", iface)
				}
			})
		})
	}
}

// TestProbeAndRemoveNames: so that existing odd names can be cleaned up,
// probing and removing keep today's pattern, minus a leading "-" (an option
// to every tool) and "." and ".." (not device names).
//
// D1 doesn't say which side Status is on. It only reads, and is how an
// admin looks at an interface with an old name before removing it, so it
// is on the probing side here, as the Stage 0 sign-off suggested; Stage 1
// item 2 confirms or changes that.
func TestProbeAndRemoveNames(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	for _, iface := range []string{"-x", ".", ".."} {
		t.Run(iface, func(t *testing.T) {
			want := knownfail.Message("Probe asked about", "Status asked about", "Remove ran for")
			knownfail.Run(t, "CF-14", 1, want, func(t testing.TB) {
				f := nodetest.New(t, shell, 0)
				n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
				if !refuse(t, f, iface, "Probe", func() error { _, err := n.Probe(ctx, []string{iface}); return err }) {
					t.Errorf("Probe asked about %q", iface)
				}
				if !refuse(t, f, iface, "Status", func() error { _, err := n.Status(ctx, []string{iface}, nil); return err }) {
					t.Errorf("Status asked about %q", iface)
				}
				if !refuse(t, f, iface, "Remove", func() error { return n.Remove(ctx, iface) }) {
					t.Errorf("Remove ran for %q", iface)
				}
			})
		})
	}
	// Control: other names outside D1 can still be probed and removed.
	f := nodetest.New(t, shell, 0)
	n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
	for _, iface := range []string{"a.b", "a+b", "all"} {
		if _, err := n.Probe(ctx, []string{iface}); err != nil {
			t.Errorf("Probe %q: %v", iface, err)
		}
		if err := n.Remove(ctx, iface); err != nil {
			t.Errorf("Remove %q: %v", iface, err)
		}
	}
	for _, iface := range []string{"a.b", "a+b"} {
		if _, err := n.Status(ctx, []string{iface}, nil); err != nil {
			t.Errorf("Status %q: %v", iface, err)
		}
	}
}

// TestDottedNameSharesFiles: networks with iface wg0 and wg0.psk on one
// node. wg0.psk's files match wg0's preshared-key pattern (wg0.psk.*), so
// writing wg0 deletes wg0.psk.conf and wg0.psk.key as unused preshared
// keys "conf" and "key".
func TestDottedNameSharesFiles(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	knownfail.Run(t, "CF-14", 1, knownfail.Message("writing wg0 deleted"), func(t testing.TB) {
		f := nodetest.New(t, shell, 0)
		n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
		if refuse(t, f, "wg0.psk", "EnsureKey", func() error { _, _, err := n.EnsureKey(ctx, "wg0.psk"); return err }) {
			return // refused, as D1 does
		}
		if refuse(t, f, "wg0.psk", "Write", func() error {
			_, err := n.Write(ctx, Write{Iface: "wg0.psk", Config: rendered(false)})
			return err
		}) {
			return
		}
		if _, _, err := n.EnsureKey(ctx, "wg0"); err != nil {
			t.Fatal(err)
		}
		if _, err := n.Write(ctx, Write{Iface: "wg0", Config: rendered(false)}); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"wg0.psk.conf", "wg0.psk.key"} {
			if _, err := os.Stat(filepath.Join(f.Dir, name)); err != nil {
				t.Errorf("writing wg0 deleted %s", name)
			}
		}
	})
}

// TestUnitSuffixName: systemd reads wg-quick@wg9.service as the unit
// wg-quick@wg9, so a write for iface "wg9.service" restarts the admin's own
// wg9 (Stage 0.2, item 2). The revert timer likewise ends up named
// wglink-revert-wg9.timer, which confirm can't find; the stubs don't model
// that part.
func TestUnitSuffixName(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	knownfail.Run(t, "CF-14", 1, knownfail.Message("which systemd applies to the admin's wg-quick@wg9"), func(t testing.TB) {
		f := nodetest.New(t, shell, 0)
		f.SetUp("wg9", true) // the admin's own
		n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "systemd"}
		if refuse(t, f, "wg9.service", "EnsureKey", func() error { _, _, err := n.EnsureKey(ctx, "wg9.service"); return err }) {
			return
		}
		if refuse(t, f, "wg9.service", "Write", func() error {
			_, err := n.Write(ctx, Write{Iface: "wg9.service", Config: rendered(false)})
			return err
		}) {
			return
		}
		for _, l := range strings.Split(f.Log(), "\n") {
			if strings.HasPrefix(l, "systemctl ") && strings.Contains(l, "wg-quick@wg9.service") {
				t.Errorf("wglink ran %q, which systemd applies to the admin's wg-quick@wg9", l)
			}
		}
	})
}

// systemdUnit is the unit systemctl takes an argument to name: the
// argument as it is if it ends in a unit type, else with ".service" added.
func systemdUnit(arg string) string {
	for _, typ := range []string{".service", ".socket", ".device", ".mount", ".automount", ".swap", ".target", ".path", ".timer", ".slice", ".scope"} {
		if strings.HasSuffix(arg, typ) {
			return arg
		}
	}
	return arg + ".service"
}

// TestRemoveUnitSuffixName: an interface named "wg9.service", made before
// D1, is removed, as renaming it to a name D1 allows does. remove.sh runs
// "systemctl disable --now wg-quick@wg9.service", which stops and disables
// the admin's own wg-quick@wg9 (Stage 0.2, item 2). Removing keeps today's
// pattern, so it can't refuse the name: every systemctl call must name the
// unit in full, with the whole interface name as the instance, such as
// wg-quick@wg9.service.service (Stage 1 decision 5a). The stubs don't
// resolve unit names; the test does, as systemctl would.
func TestRemoveUnitSuffixName(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	knownfail.Run(t, "CF-14", 1, knownfail.Message("which systemd applies to the admin's wg-quick@wg9"), func(t testing.TB) {
		f := nodetest.New(t, shell, 0)
		f.SetUp("wg9", true)         // the admin's own
		f.SetUp("wg9.service", true) // wglink's, from before D1
		f.WriteFile("wg9.service.conf", string(rendered(false)))
		n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "systemd"}
		if err := n.Remove(ctx, "wg9.service"); err != nil {
			t.Errorf("Remove: %v", err)
		}
		for _, l := range strings.Split(f.Log(), "\n") {
			if !strings.HasPrefix(l, "systemctl ") {
				continue
			}
			for _, arg := range strings.Fields(l)[1:] {
				if systemdUnit(arg) == "wg-quick@wg9.service" {
					t.Errorf("Remove ran %q, which systemd applies to the admin's wg-quick@wg9", l)
				}
			}
		}
	})
}

// TestLeadingHyphen: with iface "-x" the revert script runs
// "mv -f '-x.conf.revert' '-x.conf'", which mv reads as options, so an
// unconfirmed change is never undone (Stage 0.2, item 2).
func TestLeadingHyphen(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	knownfail.Run(t, "CF-14", 1, knownfail.Message("the revert timer left the unconfirmed change"), func(t testing.TB) {
		f := nodetest.New(t, shell, 0)
		n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "systemd"}
		if refuse(t, f, "-x", "EnsureKey", func() error { _, _, err := n.EnsureKey(ctx, "-x"); return err }) {
			return
		}
		v1, v2 := rendered(false), bytes.Replace(rendered(false), []byte("51820"), []byte("51821"), 1)
		if refuse(t, f, "-x", "Write", func() error { _, err := n.Write(ctx, Write{Iface: "-x", Config: v1}); return err }) {
			return
		}
		if refuse(t, f, "-x", "Write with a revert timer", func() error {
			_, err := n.Write(ctx, Write{Iface: "-x", Config: v2, Revert: time.Minute})
			return err
		}) {
			return
		}
		f.FireRevert("-x")
		if conf := readFile(f.Dir, "-x.conf"); !strings.Contains(conf, "ListenPort = 51820") {
			t.Errorf("the revert timer left the unconfirmed change:\n%s", wgconf.Public([]byte(conf)))
		}
	})
}

// allDump is "wg show all dump" on a node whose only WireGuard interface is
// a link renamed to "all" (Stage 0.2, item 1): every line has the
// interface's name in front, one more field than "wg show all dump" for a
// single interface. With a second interface, its 5-field line fails the
// peer-line check by luck; with one, nothing notices.
var allDump = "all\t" + secret("all private") + "\t" + secret("all public") + "\t51820\toff\n" +
	"all\t" + secret("peer one") + "\t" + secret("psk one") + "\t192.168.1.20:51820\t10.99.0.2/32\t1700000000\t1024\t2048\t25\n" +
	"all\t" + secret("peer two") + "\t" + secret("psk two") + "\t(none)\t10.99.0.3/32\t0\t0\t0\toff\n"

// allDumpNoPeers is allDump for an "all" without peers: its one line has
// the private key where the public key should be, and it is a valid key.
var allDumpNoPeers, _, _ = strings.Cut(allDump, "\n")

// allSecrets are the private and preshared keys in allDump.
var allSecrets = map[string]string{
	"the interface's private key": secret("all private"),
	"peer one's preshared key":    secret("psk one"),
	"peer two's preshared key":    secret("psk two"),
}

// maskDump does what status.sh's awk does to a dump: it hides field 1 of
// the first line and field 2 of the others.
func maskDump(dump string) string {
	var masked []string
	for i, l := range strings.Split(strings.TrimSuffix(dump, "\n"), "\n") {
		f := strings.Split(l, "\t")
		if i == 0 {
			f[0] = "(hidden)"
		} else if f[1] != "(none)" {
			f[1] = "(set)"
		}
		masked = append(masked, strings.Join(f, "\t"))
	}
	return strings.Join(masked, "\n") + "\n"
}

// TestParseDumpFieldCount: parseDump must check each line's field count, so
// a dump in "all" format (or any other shape) is refused, not read with
// every field shifted.
//
// With peers, the key check CF-01 added already refuses the all-format
// dump: a peer line's first field is the interface's name, not a key.
// Without peers, the one line's fields shift so that the private key sits
// where the public key should, and it is a valid key: only the field count
// catches that.
func TestParseDumpFieldCount(t *testing.T) {
	st := &IfaceStatus{}
	if err := st.parseDump([]byte(maskDump(allDump))); err == nil {
		t.Errorf("parseDump read a dump with 5- and 9-field lines: %+v", *st)
	}
	knownfail.Run(t, "CF-14", 1, knownfail.Message("parseDump read a dump with a 5-field interface line"), func(t testing.TB) {
		st := &IfaceStatus{}
		if err := st.parseDump([]byte(maskDump(allDumpNoPeers))); err == nil {
			t.Errorf("parseDump read a dump with a 5-field interface line: %+v", *st)
		}
	})
	// Control: wg's per-interface dump still parses.
	st = &IfaceStatus{}
	if err := st.parseDump([]byte("(hidden)\t" + keyA + "\t51820\toff\n" + keyB + "\t(set)\t(none)\t10.99.0.2/32\t0\t0\t0\toff\n")); err != nil || st.PublicKey != keyA || len(st.Peers) != 1 {
		t.Errorf("a normal dump: %+v, %v", st, err)
	}
}

// TestStatusOfAll: a link renamed to "all" is up. status.sh runs
// "wg show all dump", which dumps every interface, so the mask hides the
// wrong fields and the interface's private key, and its peers' preshared
// keys, reach the controller in what Status returns. With peers, the key
// check CF-01 added refuses the dump (see TestParseDumpFieldCount);
// without, CF-14's fix is needed.
func TestStatusOfAll(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	for _, c := range []struct {
		name   string
		ifaces []string
	}{
		{"named", []string{"all"}},
		{"every interface", AllInterfaces},
	} {
		for _, d := range []struct {
			name, dump string
			known      bool // still fails until CF-14
		}{
			{"with peers", allDump, false},
			{"without peers", allDumpNoPeers + "\n", true},
		} {
			t.Run(c.name+"/"+d.name, func(t *testing.T) {
				knownfail.RunIf(t, d.known, "CF-14", 1, knownfail.Message("Status returned"), func(t testing.TB) {
					f := nodetest.New(t, shell, 0)
					f.SetUp("all", false)
					f.WriteStub("dump.all", d.dump)
					n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
					st, err := n.Status(ctx, c.ifaces, nil)
					if err != nil {
						return // refusing is fine
					}
					got := fmt.Sprintf("%+v", st)
					for name, s := range st.Ifaces {
						got += fmt.Sprintf("\n%s: %+v", name, *s)
					}
					var found []string
					for what, s := range allSecrets {
						if strings.Contains(got, s) {
							found = append(found, what)
						}
					}
					if len(found) > 0 {
						slices.Sort(found)
						t.Errorf("Status returned %s:\n%s", strings.Join(found, ", "), got)
					}
				})
			})
		}
	}
}
