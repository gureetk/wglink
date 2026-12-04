package node

import (
	"bytes"
	"fmt"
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

// TestCreatingRefusesNames: EnsureKey and Write must refuse names outside
// D1.
func TestCreatingRefusesNames(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	for _, iface := range d1Refused {
		t.Run(iface, func(t *testing.T) {
			want := knownfail.Message("EnsureKey made a key for", "Write installed a config for")
			knownfail.Run(t, "CF-14", 1, want, func(t testing.TB) {
				f := nodetest.New(t, shell, 0)
				n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
				if _, _, err := n.EnsureKey(ctx, iface); err == nil {
					t.Errorf("EnsureKey made a key for %q", iface)
				}
				// A key made some other way: Write must still refuse.
				f.WriteFile(iface+".key", "priv000000000000000000000000000000000000001=\n")
				if _, err := n.Write(ctx, Write{Iface: iface, Config: rendered(false)}); err == nil {
					t.Errorf("Write installed a config for %q", iface)
				}
			})
		})
	}
}

// TestProbeAndRemoveNames: so that existing odd names can be cleaned up,
// probing and removing keep today's pattern, minus a leading "-" (an option
// to every tool) and "." and ".." (not device names).
func TestProbeAndRemoveNames(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	for _, iface := range []string{"-x", ".", ".."} {
		t.Run(iface, func(t *testing.T) {
			want := knownfail.Message("Probe asked about", "Remove ran for")
			knownfail.Run(t, "CF-14", 1, want, func(t testing.TB) {
				f := nodetest.New(t, shell, 0)
				n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
				if _, err := n.Probe(ctx, []string{iface}); err == nil {
					t.Errorf("Probe asked about %q", iface)
				}
				if err := n.Remove(ctx, iface); err == nil {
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
		if _, _, err := n.EnsureKey(ctx, "wg0.psk"); err != nil {
			return // refused, as D1 does
		}
		if _, err := n.Write(ctx, Write{Iface: "wg0.psk", Config: rendered(false)}); err != nil {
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
		if _, _, err := n.EnsureKey(ctx, "wg9.service"); err != nil {
			return
		}
		if _, err := n.Write(ctx, Write{Iface: "wg9.service", Config: rendered(false)}); err != nil {
			return
		}
		for _, l := range strings.Split(f.Log(), "\n") {
			if strings.HasPrefix(l, "systemctl ") && strings.Contains(l, "wg-quick@wg9.service") {
				t.Errorf("wglink ran %q, which systemd applies to the admin's wg-quick@wg9", l)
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
		if _, _, err := n.EnsureKey(ctx, "-x"); err != nil {
			return
		}
		v1, v2 := rendered(false), bytes.Replace(rendered(false), []byte("51820"), []byte("51821"), 1)
		if _, err := n.Write(ctx, Write{Iface: "-x", Config: v1}); err != nil {
			return
		}
		if _, err := n.Write(ctx, Write{Iface: "-x", Config: v2, Revert: time.Minute}); err != nil {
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

// allSecrets are the private and preshared keys in allDump.
var allSecrets = map[string]string{
	"the interface's private key": secret("all private"),
	"peer one's preshared key":    secret("psk one"),
	"peer two's preshared key":    secret("psk two"),
}

// TestParseDumpFieldCount: parseDump must check each line's field count, so
// a dump in "all" format (or any other shape) is refused, not read with
// every field shifted.
func TestParseDumpFieldCount(t *testing.T) {
	// The all-format dump after status.sh's mask, which hides field 1 of
	// the first line and field 2 of the others.
	var masked []string
	for i, l := range strings.Split(strings.TrimSuffix(allDump, "\n"), "\n") {
		f := strings.Split(l, "\t")
		if i == 0 {
			f[0] = "(hidden)"
		} else if f[1] != "(none)" {
			f[1] = "(set)"
		}
		masked = append(masked, strings.Join(f, "\t"))
	}
	knownfail.Run(t, "CF-14", 1, knownfail.Message("parseDump read a dump with 5- and 9-field lines"), func(t testing.TB) {
		st := &IfaceStatus{}
		if err := st.parseDump([]byte(strings.Join(masked, "\n") + "\n")); err == nil {
			t.Errorf("parseDump read a dump with 5- and 9-field lines: %+v", *st)
		}
	})
	// Control: wg's per-interface dump still parses.
	st := &IfaceStatus{}
	if err := st.parseDump([]byte("(hidden)\t" + keyA + "\t51820\toff\n" + keyB + "\t(set)\t(none)\t10.99.0.2/32\t0\t0\t0\toff\n")); err != nil || st.PublicKey != keyA || len(st.Peers) != 1 {
		t.Errorf("a normal dump: %+v, %v", st, err)
	}
}

// TestStatusOfAll: a link renamed to "all" is up. status.sh runs
// "wg show all dump", which dumps every interface, so the mask hides the
// wrong fields and both the interface's private key and its peers'
// preshared keys reach the controller, in what Status returns.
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
		t.Run(c.name, func(t *testing.T) {
			knownfail.Run(t, "CF-14", 1, knownfail.Message("Status returned"), func(t testing.TB) {
				f := nodetest.New(t, shell, 0)
				f.SetUp("all", false)
				f.WriteStub("dump.all", allDump)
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
