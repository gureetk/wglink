package node

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
)

// F-01 of the final check: a hub that something other than wglink started,
// such as an rc script or "wg-quick up" by hand on a node without systemd,
// runs without forwarding. The probe and status report each interface's
// forwarding, as read from the files a hub's write turns it on with, so
// that plan can list it and status can note it.

// TestParseForwarding: what Probe and Status make of "@forwarding". Only
// the kernel's 0 and 1, for "ipv4" or "ipv6", count; anything else is
// unknown, which plan leaves alone.
func TestParseForwarding(t *testing.T) {
	long := strings.Repeat("1", 1<<16)
	for _, c := range []struct {
		name       string
		lines      []string
		want4      Forwarding
		want6      Forwarding
		have4      bool // ipv4 is in the map at all
		have6      bool
		otherField bool // the pending line after it still counts
	}{
		{"off", []string{"ipv4 0"}, ForwardOff, ForwardUnknown, true, false, false},
		{"on", []string{"ipv4 1"}, ForwardOn, ForwardUnknown, true, false, false},
		{"both families", []string{"ipv4 0", "ipv6 1"}, ForwardOff, ForwardOn, true, true, false},
		{"IPv6 off", []string{"ipv4 1", "ipv6 0"}, ForwardOn, ForwardOff, true, true, false},
		{"none", nil, ForwardUnknown, ForwardUnknown, false, false, false},
		{"the word unknown", []string{"ipv4 unknown"}, ForwardUnknown, ForwardUnknown, true, false, false},
		{"empty state", []string{"ipv4"}, ForwardUnknown, ForwardUnknown, true, false, false},
		{"empty state after a space", []string{"ipv4 "}, ForwardUnknown, ForwardUnknown, true, false, false},
		{"2", []string{"ipv4 2"}, ForwardUnknown, ForwardUnknown, true, false, false},
		{"01", []string{"ipv4 01"}, ForwardUnknown, ForwardUnknown, true, false, false},
		{"space after", []string{"ipv4 1 "}, ForwardUnknown, ForwardUnknown, true, false, false},
		{"two spaces", []string{"ipv4  1"}, ForwardUnknown, ForwardUnknown, true, false, false},
		{"CR", []string{"ipv4 1\r"}, ForwardUnknown, ForwardUnknown, true, false, false},
		{"escape", []string{"ipv4 \x1b[31m1"}, ForwardUnknown, ForwardUnknown, true, false, false},
		{"very long", []string{"ipv4 " + long}, ForwardUnknown, ForwardUnknown, true, false, false},
		{"unknown family", []string{"ipv5 0", "IPV4 0", "ipv4x 0"}, ForwardUnknown, ForwardUnknown, false, false, false},
		{"two states", []string{"ipv4 1", "ipv4 0"}, ForwardUnknown, ForwardUnknown, true, false, false},
		{"the same state twice", []string{"ipv6 0", "ipv6 0"}, ForwardUnknown, ForwardOff, false, true, false},
		{"other fields stay", []string{"ipv4 0", "ipv6 1"}, ForwardOff, ForwardOn, true, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			lines := []string{"@probe 1", "@forwarding ipv4 1", "@iface wg-lab", "@up", "@link wireguard"}
			for _, l := range c.lines {
				lines = append(lines, "@forwarding "+l)
			}
			if c.otherField {
				lines = append(lines, "@pending armed")
			}
			lines = append(lines, "@end", "")
			f, err := parseProbe([]byte(strings.Join(lines, "\n")))
			if err != nil {
				t.Fatal(err)
			}
			i := f.Ifaces["wg-lab"]
			_, has4 := i.Forwarding["ipv4"]
			_, has6 := i.Forwarding["ipv6"]
			if i.Forwarding["ipv4"] != c.want4 || i.Forwarding["ipv6"] != c.want6 || has4 != c.have4 || has6 != c.have6 || len(i.Forwarding) > 2 {
				t.Errorf("Forwarding = %v, want ipv4 %v (%v), ipv6 %v (%v)", i.Forwarding, c.want4, c.have4, c.want6, c.have6)
			}
			if !i.Up || i.Link != LinkWireGuard || (i.Pending == PendingArmed) != c.otherField {
				t.Errorf("other fields: %+v", i)
			}
		})
	}

	// A line before any "@iface" belongs to no interface.
	f, err := parseProbe([]byte("@probe 1\n@forwarding ipv4 0\n@end\n"))
	if err != nil || len(f.Ifaces) != 0 {
		t.Errorf("%v %v", f, err)
	}

}

// fwdFiles are a fake's files for wg-lab's forwarding, and the machine's
// IPv6 one.
type fwdFiles struct{ v4, v6, all6 string }

func fwdFilesOf(f *nodetest.Fake, iface string) fwdFiles {
	return fwdFiles{
		v4:   filepath.Join(f.Sysctl, "net/ipv4/conf", iface, "forwarding"),
		v6:   filepath.Join(f.Sysctl, "net/ipv6/conf", iface, "force_forwarding"),
		all6: filepath.Join(f.Sysctl, "net/ipv6/conf/all/forwarding"),
	}
}

// put writes text to path, or with text "-" removes it.
func put(t *testing.T, path, text string) {
	t.Helper()
	os.RemoveAll(path)
	if text == "-" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestProbeReportsForwarding: the probe reads an interface's forwarding
// from the files a hub's write turns it on with, for both families, and
// passes on nothing but the kernel's 0 or 1. It changes nothing.
func TestProbeReportsForwarding(t *testing.T) {
	cases := []struct {
		name         string
		v4, v6, all6 string // file contents; "-" for none
		want4, want6 Forwarding
	}{
		{"both off", "0\n", "0\n", "-", ForwardOff, ForwardOff},
		{"both on", "1\n", "1\n", "-", ForwardOn, ForwardOn},
		{"IPv4 on, IPv6 off", "1\n", "0\n", "0\n", ForwardOn, ForwardOff},
		{"IPv4 off, IPv6 on", "0\n", "1\n", "0\n", ForwardOff, ForwardOn},
		// Before Linux 6.17 there is no switch for IPv6 on one interface.
		{"no IPv6 switch", "0\n", "-", "0\n", ForwardOff, ForwardUnknown},
		// The machine forwards IPv6 from every interface.
		{"the machine forwards IPv6", "0\n", "0\n", "1\n", ForwardOff, ForwardOn},
		{"no newline", "1", "0", "-", ForwardOn, ForwardOff},
		{"empty", "", "", "-", ForwardUnknown, ForwardUnknown},
		{"2", "2\n", "2\n", "-", ForwardUnknown, ForwardUnknown},
		{"01", "01\n", " 1\n", "-", ForwardUnknown, ForwardUnknown},
		{"two lines", "1\n1\n", "0\n0\n", "-", ForwardUnknown, ForwardUnknown},
		{"very long", strings.Repeat("1", 200000), strings.Repeat("0", 200000), "-", ForwardUnknown, ForwardUnknown},
		// A value that would add lines of its own, and so fields.
		{"lines of its own", "0\n@pending armed\n@pub x\n@forwarding ipv6 1\n", "0\n@end\n", "-", ForwardUnknown, ForwardUnknown},
		{"the global file isn't the interface's", "0\n", "-", "1\n", ForwardOff, ForwardUnknown},
	}
	for _, h := range nodetest.Hostile {
		cases = append(cases, struct {
			name         string
			v4, v6, all6 string
			want4, want6 Forwarding
		}{"hostile " + h.Name, "1" + h.Text, h.Text + "0", "-", ForwardUnknown, ForwardUnknown})
	}
	for name, shell := range nodetest.Shells(t) {
		for _, userland := range nodetest.Userlands() {
			t.Run(name+"/"+userland, func(t *testing.T) {
				nodetest.NeedStubbedIP(t, shell)
				f := nodetest.NewIn(t, shell, 0, userland)
				n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
				files := fwdFilesOf(f, "wg-lab")

				// Down: no link, no files, nothing known.
				facts, err := n.Probe(ctx, []string{"wg-lab"})
				if err != nil {
					t.Fatal(err)
				}
				if got := facts.Ifaces["wg-lab"].Forwarding; len(got) != 0 {
					t.Errorf("down: %v", got)
				}

				f.SetUp("wg-lab", false)
				for _, c := range cases {
					put(t, files.v4, c.v4)
					put(t, files.v6, c.v6)
					put(t, files.all6, c.all6)
					out, err := n.run(ctx, "probe", map[string]string{"WG_IFACES": "wg-lab"})
					if err != nil {
						t.Fatalf("%s: %v", c.name, err)
					}
					facts, err := parseProbe(out)
					if err != nil {
						t.Fatalf("%s: %v", c.name, err)
					}
					i := facts.Ifaces["wg-lab"]
					if i.Forwarding["ipv4"] != c.want4 || i.Forwarding["ipv6"] != c.want6 {
						t.Errorf("%s: %v, want ipv4 %v, ipv6 %v", c.name, i.Forwarding, c.want4, c.want6)
					}
					if !i.Up || i.Pending != NotPending || i.PubKey != "" || len(i.BadKeys) > 0 {
						t.Errorf("%s: the files changed other fields: %+v", c.name, i)
					}
					// What the files hold never leaves the node: each
					// "@forwarding" line ends in 0, 1 or "unknown".
					for _, l := range strings.Split(string(out), "\n") {
						if rest, ok := strings.CutPrefix(l, "@forwarding "); ok {
							if fam, st, _ := strings.Cut(rest, " "); (fam != "ipv4" && fam != "ipv6") || (st != "0" && st != "1" && st != "unknown") {
								t.Errorf("%s: probe printed %q", c.name, l)
							}
						}
					}
					if what := nodetest.Inert(string(out), true); what != "" {
						t.Errorf("%s: probe printed %s", c.name, what)
					}
					// The probe only reads.
					for path, text := range map[string]string{files.v4: c.v4, files.v6: c.v6, files.all6: c.all6} {
						got, err := os.ReadFile(path)
						if text == "-" && !os.IsNotExist(err) || text != "-" && string(got) != text {
							t.Errorf("%s: probe changed %s: %q %v", c.name, path, got, err)
						}
					}
				}

				// A file it can't read, such as a directory in its place.
				put(t, files.v4, "-")
				if err := os.MkdirAll(files.v4, 0o755); err != nil {
					t.Fatal(err)
				}
				put(t, files.v6, "0\n")
				facts, err = n.Probe(ctx, []string{"wg-lab"})
				if err != nil {
					t.Fatal(err)
				}
				if got := facts.Ifaces["wg-lab"].Forwarding; got["ipv4"] != ForwardUnknown || got["ipv6"] != ForwardOff {
					t.Errorf("unreadable: %v", got)
				}
			})
		}
	}
}

// TestProbeForwardingOfReservedNames: a link named "default" or "all" has
// no sysctl files of its own; those names are Linux's directories for the
// whole machine, whose forwarding isn't the link's.
func TestProbeForwardingOfReservedNames(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubbedIP(t, shell)
	f := nodetest.New(t, shell, 0)
	for _, iface := range []string{"all", "default", "wg-lab"} {
		f.SetUp(iface, false)
	}
	n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
	facts, err := n.Probe(ctx, []string{"all", "default", "wg-lab"})
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range []string{"all", "default"} {
		if got := facts.Ifaces[iface].Forwarding; len(got) != 0 {
			t.Errorf("%s: %v", iface, got)
		}
	}
	if got := facts.Ifaces["wg-lab"].Forwarding; got["ipv4"] != ForwardOff || got["ipv6"] != ForwardOff {
		t.Errorf("wg-lab: %v", got)
	}
}
