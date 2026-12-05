package node

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/wgconf"
)

// Tests for CF-14: interface names. Every call that creates something for
// a name takes only names wgconf.ValidIface allows (decision D1). Probing,
// status and removal also take older names, so they can be cleaned up.
// Scripts name systemd units in full (Stage 1 decision 5a), give other
// tools "--" before operands, and never ask wg about a name it reads as a
// keyword.

// d1Refused are names wg-quick's pattern accepts and D1 refuses for
// anything wglink creates.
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
// for a name, EnsureKey, RotateKey, Write, SetPSKs and Confirm, must refuse
// names outside D1 before anything runs on the node. Probe, Status and
// Remove are on the other side: see TestProbeAndRemoveNames.
func TestCreatingRefusesNames(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	for _, iface := range d1Refused {
		t.Run(iface, func(t *testing.T) {
			f := nodetest.New(t, shell, 0)
			n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
			if !refuse(t, f, iface, "EnsureKey", func() error { _, _, err := n.EnsureKey(ctx, iface); return err }) {
				t.Errorf("EnsureKey made a key for %q", iface)
			}
			// Each later call finds the node as if the calls before it
			// had worked: a key made some other way, and a change with a
			// revert timer armed. Each must still refuse.
			f.WriteFile(iface+".key", "priv00000000000000000000000000000000000001A=\n")
			if !refuse(t, f, iface, "RotateKey", func() error { _, err := n.RotateKey(ctx, iface); return err }) {
				t.Errorf("RotateKey made a key for %q", iface)
			}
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
	}
}

// TestProbeAndRemoveNames: so that existing odd names can be cleaned up,
// probing and removing keep wg-quick's pattern, minus a leading "-" (an
// option to every tool) and "." and ".." (not device names).
//
// D1 doesn't say which side Status is on. It only reads, and the engine
// asks it about the name the state file records, which is the old name
// until the apply that renames it, so it is on the probing side.
func TestProbeAndRemoveNames(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	for _, iface := range []string{"-x", "-", ".", ".."} {
		t.Run(iface, func(t *testing.T) {
			f := nodetest.New(t, shell, 0)
			n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
			if !refuse(t, f, iface, "Probe", func() error { _, err := n.Probe(ctx, []string{iface}); return err }) {
				t.Errorf("Probe asked about %q", iface)
			}
			if !refuse(t, f, iface, "Status", func() error { _, err := n.Status(ctx, []string{iface}, nil); return err }) {
				t.Errorf("Status asked about %q", iface)
			}
			if !refuse(t, f, iface, "Status with a ping", func() error {
				_, err := n.Status(ctx, nil, []PingTarget{{Iface: iface, Addr: netip.MustParseAddr("10.99.0.2")}})
				return err
			}) {
				t.Errorf("Status pinged through %q", iface)
			}
			if !refuse(t, f, iface, "Remove", func() error { _, err := n.Remove(ctx, iface); return err }) {
				t.Errorf("Remove ran for %q", iface)
			}
		})
	}
	// Controls: other names outside D1 can still be probed, read and
	// removed, and the reserved names are matched exactly.
	f := nodetest.New(t, shell, 0)
	n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
	for _, iface := range []string{"a.b", "a+b", "a=b", "_x", "wg9.service", "all", "default", "interfaces", "ALL", "all0", "defaults"} {
		if _, err := n.Probe(ctx, []string{iface}); err != nil {
			t.Errorf("Probe %q: %v", iface, err)
		}
		if _, err := n.Status(ctx, []string{iface}, nil); err != nil {
			t.Errorf("Status %q: %v", iface, err)
		}
		// Remove needs a config wglink wrote, as one from before D1.
		f.WriteFile(iface+".conf", string(rendered(false)))
		if _, err := n.Remove(ctx, iface); err != nil {
			t.Errorf("Remove %q: %v", iface, err)
		}
		if readFile(f.Dir, iface+".conf") != "" {
			t.Errorf("Remove %q left its config", iface)
		}
	}
	for _, iface := range []string{"ALL", "all0", "defaults", "Interfaces"} {
		if !wgconf.ValidIface(iface) {
			t.Errorf("ValidIface(%q) = false", iface)
		}
	}
}

// TestDottedNameSharesFiles: networks with iface wg0 and wg0.psk on one
// node. wg0.psk's files match wg0's preshared-key pattern (wg0.psk.*), so
// writing wg0 would delete wg0.psk.conf and wg0.psk.key as unused
// preshared keys "conf" and "key". D1 refuses the dotted name.
func TestDottedNameSharesFiles(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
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
}

// TestUnitSuffixName: systemd reads wg-quick@wg9.service as the unit
// wg-quick@wg9, so a write for iface "wg9.service" would restart the
// admin's own wg9 (Stage 0.2, item 2). D1 refuses the name.
func TestUnitSuffixName(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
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
// D1, is removed, as renaming it to a name D1 allows does. Removing keeps
// wg-quick's pattern, so it can't refuse the name: every systemctl call
// must name the unit in full, with the whole interface name as the
// instance, wg-quick@wg9.service.service (Stage 1 decision 5a), and leave
// the admin's own wg-quick@wg9 running (Stage 0.2, item 2: before, it was
// stopped and disabled).
func TestRemoveUnitSuffixName(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	f := nodetest.New(t, shell, 0)
	f.SetUp("wg9", true)         // the admin's own
	f.SetUp("wg9.service", true) // wglink's, from before D1
	f.WriteFile("wg9.service.conf", string(rendered(false)))
	n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "systemd"}
	if _, err := n.Remove(ctx, "wg9.service"); err != nil {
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
	log := f.Log()
	for _, want := range []string{"systemctl stop wglink-revert-wg9.service.timer\n", "systemctl disable --now --quiet wg-quick@wg9.service.service\n"} {
		if !strings.Contains(log, want) {
			t.Errorf("Remove didn't run %q:\n%s", strings.TrimSpace(want), log)
		}
	}
	if !f.Up("wg9") {
		t.Errorf("Remove took the admin's wg9 down:\n%s", log)
	}
	if f.Up("wg9.service") || readFile(f.Dir, "wg9.service.conf") != "" {
		t.Errorf("Remove left wg9.service:\n%s", log)
	}
}

// TestUnitNames: units are named in full, with the interface name escaped
// for the instance as systemctl escapes a unit name it is given
// ("systemd-escape --mangle"), so wglink addresses the unit systemctl made
// for a name, and for names D1 allows, the same unit as always.
func TestUnitNames(t *testing.T) {
	for iface, want := range map[string]string{
		"wg-lab":      "wg-quick@wg-lab.service",
		"wg_9":        "wg-quick@wg_9.service",
		"WG0":         "wg-quick@WG0.service",
		"wg9.service": "wg-quick@wg9.service.service",
		"wg9.timer":   "wg-quick@wg9.timer.service",
		"a.b":         "wg-quick@a.b.service",
		"a+b":         `wg-quick@a\x2bb.service`,
		"a=b":         `wg-quick@a\x3db.service`,
		"_x":          "wg-quick@_x.service",
	} {
		if got := "wg-quick@" + unitInstance(iface) + ".service"; got != want {
			t.Errorf("unit for %q = %q, want %q", iface, got, want)
		}
		if esc, err := exec.LookPath("systemd-escape"); err == nil {
			out, err := exec.Command(esc, "--mangle", "--", "wg-quick@"+iface+".service").Output()
			if got := strings.TrimSpace(string(out)); err != nil || got != want {
				t.Errorf("systemd-escape --mangle for %q = %q, %v; want %q", iface, got, err, want)
			}
		}
	}

	// What the scripts run, for an old name with "+" removed under systemd.
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	f := nodetest.New(t, shell, 0)
	n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "systemd"}
	f.WriteFile("a+b.conf", string(rendered(false)))
	if _, err := n.Remove(ctx, "a+b"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`systemctl stop wglink-revert-a\x2bb.timer`, `systemctl disable --now --quiet wg-quick@a\x2bb.service`} {
		if !strings.Contains(f.Log(), want+"\n") {
			t.Errorf("Remove didn't run %q:\n%s", want, f.Log())
		}
	}
}

// TestLeadingHyphen: with iface "-x" the revert script ran
// "mv -f '-x.conf.revert' '-x.conf'", which mv reads as options, so an
// unconfirmed change was never undone (Stage 0.2, item 2). D1 refuses the
// name; TestRevertScriptOperands checks the scripts on their own.
func TestLeadingHyphen(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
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
}

// TestRevertScriptOperands runs the scripts themselves, past Go's checks,
// for a name that starts with "-": the revert script works in the config
// directory, where file names are bare, and must give mv and rm "--" first.
// Under every shell and userland.
func TestRevertScriptOperands(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			f := nodetest.New(t, shell, 0)
			n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "systemd"}
			const iface = "-x"
			write := func(config []byte, revert string) {
				t.Helper()
				out, err := n.run(ctx, "write", map[string]string{
					"WG_IFACE": iface, "WG_CONFIG": string(config), "WG_MODE": "restart", "WG_ADOPT": "0",
					"WG_REVERT": revert, "WG_FORWARD": "", "WG_HAVE": "", "WG_NEW": "0",
				})
				if err != nil {
					t.Fatalf("write: %v\n%s", err, out)
				}
			}
			if out, err := n.run(ctx, "key", map[string]string{"WG_IFACE": iface, "WG_ROTATE": "0"}); err != nil {
				t.Fatalf("key: %v\n%s", err, out)
			}
			write(rendered(false), "0")
			write(bytes.Replace(rendered(false), []byte("51820"), []byte("51821"), 1), "60")
			f.FireRevert(iface)
			if conf := readFile(f.Dir, iface+".conf"); !strings.Contains(conf, "ListenPort = 51820") {
				t.Errorf("the revert timer left the unconfirmed change:\n%s", wgconf.Public([]byte(conf)))
			}
			for _, left := range []string{iface + ".conf.revert", "." + iface + ".revert"} {
				if _, err := os.Stat(filepath.Join(f.Dir, left)); err == nil {
					t.Errorf("the revert timer left %s", left)
				}
			}
		})
	}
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

// maskDump does what status.sh's awk did to a dump before it checked field
// counts: it hides field 1 of the first line and field 2 of the others.
func maskDump(dump string) string {
	var masked []string
	for i, l := range strings.Split(strings.TrimSuffix(dump, "\n"), "\n") {
		f := strings.Split(l, "\t")
		if i == 0 {
			f[0] = "(hidden)"
		} else if len(f) > 1 && f[1] != "(none)" {
			f[1] = "(set)"
		}
		masked = append(masked, strings.Join(f, "\t"))
	}
	return strings.Join(masked, "\n") + "\n"
}

// TestParseDumpFieldCount: parseDump must check each line's field count, so
// a dump in "all" format, or any other shape, is refused, not read with
// every field shifted. This is Go's own check, as if status.sh hadn't
// checked the dump first.
//
// With peers, the key check CF-01 added also refuses the all-format dump:
// a peer line's first field is the interface's name, not a key. Without
// peers, the one line's fields shift so that the private key sits where
// the public key should, and it is a valid key: only the field count
// catches that.
func TestParseDumpFieldCount(t *testing.T) {
	iface := "(hidden)\t" + keyA + "\t51820\toff"
	peer := keyB + "\t(set)\t(none)\t10.99.0.2/32\t0\t0\t0\toff"
	for name, dump := range map[string]string{
		"all format":                   maskDump(allDump),
		"all format without peers":     maskDump(allDumpNoPeers),
		"3-field interface line":       "(hidden)\t" + keyA + "\t51820\n",
		"5-field interface line":       iface + "\textra\n",
		"7-field peer line":            iface + "\n" + keyB + "\t(set)\t(none)\t10.99.0.2/32\t0\t0\t0\n",
		"9-field peer line":            iface + "\n" + peer + "\textra\n",
		"an empty line":                iface + "\n\n" + peer + "\n",
		"a line status.sh replaced":    iface + "\n(malformed)\n",
		"interface line it replaced":   "(malformed)\n" + peer + "\n",
		"a peer line after a good one": iface + "\n" + peer + "\n" + peer + "\tx\n",
	} {
		st := &IfaceStatus{}
		if err := st.parseDump([]byte(dump)); err == nil {
			t.Errorf("%s: parseDump read %q: %+v", name, dump, *st)
		}
	}
	// Control: wg's per-interface dump still parses.
	st := &IfaceStatus{}
	if err := st.parseDump([]byte(iface + "\n" + peer + "\n")); err != nil || st.PublicKey != keyA || len(st.Peers) != 1 {
		t.Errorf("a normal dump: %+v, %v", st, err)
	}
}

// TestStatusOfAll: a link renamed to "all" is up. "wg show all dump" would
// dump every interface, so the mask would hide the wrong fields and the
// interface's private key, and its peers' preshared keys, would reach the
// controller (Stage 0.2, item 1). status.sh never asks wg about a reserved
// name: Status reports the link up, with nothing from wg.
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
		for _, d := range []struct{ name, dump string }{
			{"with peers", allDump},
			{"without peers", allDumpNoPeers + "\n"},
		} {
			t.Run(c.name+"/"+d.name, func(t *testing.T) {
				f := nodetest.New(t, shell, 0)
				f.SetUp("all", false)
				f.WriteStub("dump.all", d.dump)
				n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
				st, err := n.Status(ctx, c.ifaces, nil)
				if err != nil {
					t.Fatalf("Status: %v", err)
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
				if a := st.Ifaces["all"]; a == nil || !a.Up || a.PublicKey != "" || len(a.Peers) > 0 {
					t.Errorf("all: %+v", a)
				}
				if strings.Contains(f.Log(), "wg show all dump") {
					t.Errorf("status.sh asked wg about all:\n%s", f.Log())
				}
			})
		}
	}
}

// TestStatusDumpFieldCount: whatever wg prints, status.sh masks by field,
// so a line with fields in other places than one interface's dump has
// them must not get through: here wg-lab's dump has the "all" format.
// status.sh replaces the lines, and Go refuses the dump.
func TestStatusDumpFieldCount(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			f := nodetest.New(t, shell, 0)
			f.SetUp("wg-lab", false)
			f.WriteStub("dump.wg-lab", strings.ReplaceAll(allDump, "all\t", "wg-lab\t"))
			out := runScript(t, f, "status", map[string]string{"WG_IFACES": "wg-lab", "WG_PING": ""})
			for what, s := range allSecrets {
				if bytes.Contains(out, []byte(s)) {
					t.Errorf("status.sh: %s survived the mask:\n%s", what, linesWith(out, s))
				}
			}
			n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
			if st, err := n.Status(ctx, []string{"wg-lab"}, nil); err == nil {
				t.Errorf("Status read the dump: %+v", st.Ifaces["wg-lab"])
			}
		})
	}
}

// TestProbeReservedNames: probe.sh doesn't ask wg for the running key of an
// interface named all or interfaces, which wg reads as keywords: "wg show
// all public-key" lists every interface's key, and "wg show interfaces
// public-key" prints wg's usage.
func TestProbeReservedNames(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	nodetest.NeedStubbedIP(t, shell)
	f := nodetest.New(t, shell, 0)
	for _, iface := range []string{"all", "interfaces", "default"} {
		f.SetUp(iface, false)
	}
	n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
	facts, err := n.Probe(ctx, []string{"all", "interfaces", "default"})
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range []string{"all", "interfaces", "default"} {
		if i := facts.Ifaces[iface]; i == nil || !i.Up || i.LivePub != "" || len(i.BadKeys) > 0 {
			t.Errorf("%s: %+v", iface, i)
		}
		if strings.Contains(f.Log(), "wg show "+iface+" public-key") {
			t.Errorf("probe.sh asked wg about %s:\n%s", iface, f.Log())
		}
	}
}
