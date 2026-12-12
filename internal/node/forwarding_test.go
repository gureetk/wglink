package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/wgconf"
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
			check := func(what string, got map[string]Forwarding) {
				t.Helper()
				_, has4 := got["ipv4"]
				_, has6 := got["ipv6"]
				if got["ipv4"] != c.want4 || got["ipv6"] != c.want6 || has4 != c.have4 || has6 != c.have6 || len(got) > 2 {
					t.Errorf("%s: Forwarding = %v, want ipv4 %v (%v), ipv6 %v (%v)", what, got, c.want4, c.have4, c.want6, c.have6)
				}
			}
			check("probe", i.Forwarding)
			if !i.Up || i.Link != LinkWireGuard || (i.Pending == PendingArmed) != c.otherField {
				t.Errorf("other fields: %+v", i)
			}

			// status.sh names the interface in each line, as in its others.
			for _, state := range []string{"up\n(hidden)\t(none)\t51820\toff", "unread"} {
				lines := []string{"@now 1", "@forwarding wg-lab ipv4 1", "@iface wg-lab " + state}
				for _, l := range c.lines {
					lines = append(lines, "@forwarding wg-lab "+l)
				}
				if c.otherField {
					lines = append(lines, "@pending wg-lab armed")
				}
				lines = append(lines, "@end", "")
				st, err := parseStatus([]byte(strings.Join(lines, "\n")))
				if err != nil {
					t.Fatal(err)
				}
				is := st.Ifaces["wg-lab"]
				check("status "+state, is.Forwarding)
				if !is.Up || (is.Pending == PendingArmed) != c.otherField {
					t.Errorf("status %s: other fields: %+v", state, is)
				}
			}
		})
	}

	// status: a line for an interface that isn't up, or that status didn't
	// report, or with no name, belongs to none.
	for _, out := range []string{
		"@now 1\n@iface wg-lab down\n@forwarding wg-lab ipv4 0\n@end\n",
		"@now 1\n@iface wg-lab other\n@forwarding wg-lab ipv4 0\n@end\n",
		"@now 1\n@iface wg-lab skipped\n@forwarding wg-lab ipv4 0\n@end\n",
		"@now 1\n@iface wg-lab unread\n@forwarding wg-x ipv4 0\n@forwarding  ipv4 0\n@forwarding\n@forwarding ipv4 0\n@end\n",
	} {
		st, err := parseStatus([]byte(out))
		if err != nil {
			t.Fatal(err)
		}
		for name, i := range st.Ifaces {
			if len(i.Forwarding) > 0 {
				t.Errorf("%q: %s: %v", out, name, i.Forwarding)
			}
		}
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
				put(t, files.v4, "0\n")
				st, err := n.Status(ctx, []string{"wg-lab"}, nil)
				if err != nil {
					t.Fatal(err)
				}
				if got := st.Ifaces["wg-lab"]; got.Up || len(got.Forwarding) != 0 {
					t.Errorf("status, down: %+v", got)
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
					// status reads it the same way.
					out, err = n.run(ctx, "status", map[string]string{"WG_IFACES": "wg-lab", "WG_PING": ""})
					if err != nil {
						t.Fatalf("%s: status: %v", c.name, err)
					}
					st, err := parseStatus(out)
					if err != nil {
						t.Fatalf("%s: status: %v", c.name, err)
					}
					if got := st.Ifaces["wg-lab"].Forwarding; got["ipv4"] != c.want4 || got["ipv6"] != c.want6 {
						t.Errorf("%s: status: %v, want ipv4 %v, ipv6 %v", c.name, got, c.want4, c.want6)
					}
					for _, l := range strings.Split(string(out), "\n") {
						if rest, ok := strings.CutPrefix(l, "@forwarding "); ok {
							if f := strings.Split(rest, " "); len(f) != 3 || f[0] != "wg-lab" || (f[1] != "ipv4" && f[1] != "ipv6") || (f[2] != "0" && f[2] != "1" && f[2] != "unknown") {
								t.Errorf("%s: status printed %q", c.name, l)
							}
						}
					}
					if what := nodetest.Inert(string(out), true); what != "" {
						t.Errorf("%s: status printed %s", c.name, what)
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
	st, err := n.Status(ctx, []string{"all", "default", "wg-lab"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range []string{"all", "default"} {
		if got := st.Ifaces[iface].Forwarding; len(got) != 0 {
			t.Errorf("status: %s: %v", iface, got)
		}
	}
	if got := st.Ifaces["wg-lab"].Forwarding; got["ipv4"] != ForwardOff || got["ipv6"] != ForwardOff {
		t.Errorf("status: wg-lab: %v", got)
	}
}

// nodeFiles is what turning on forwarding must leave as it is: every file
// in the fake's config directory and in its systemd units' directory, by
// path, with its mode and content.
func nodeFiles(t *testing.T, f *nodetest.Fake) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, root := range []string{f.Dir, f.Units} {
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			data := ""
			if !d.IsDir() {
				b, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				data = string(b)
			}
			out[path] = info.Mode().String() + " " + data
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// startedByHand is a hub on a fake node without systemd: wglink wrote and
// started it, with forwarding on, and then something else took it down and
// up again ("wg-quick down", "wg-quick up", as by hand or an rc script),
// which left forwarding off. It returns the Node and the config as Probe
// sends it.
func startedByHand(t *testing.T, f *nodetest.Fake, hub []byte) (Node, []byte) {
	t.Helper()
	n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
	if _, _, err := n.EnsureKey(ctx, "wg-lab"); err != nil {
		t.Fatal(err)
	}
	have, err := n.Write(ctx, Write{Iface: "wg-lab", Config: hub})
	if err != nil {
		t.Fatal(err)
	}
	if f.Forwarding("wg-lab", "ipv4") != "1" {
		t.Fatalf("the write didn't turn forwarding on: %q", f.Forwarding("wg-lab", "ipv4"))
	}
	f.WgQuick("down", "wg-lab")
	f.WgQuick("up", "wg-lab")
	if got4, got6 := f.Forwarding("wg-lab", "ipv4"), f.Forwarding("wg-lab", "ipv6"); got4 != "0" || got6 != "0" {
		t.Fatalf("after a start by hand: forwarding %q, IPv6 %q", got4, got6)
	}
	return n, have
}

// changing lists the stub calls in log that change something on a node:
// every call but "wg show" and "systemctl show"/"is-active"/"is-enabled".
func changing(log string) []string {
	var out []string
	for _, call := range strings.Split(strings.TrimSpace(log), "\n") {
		switch {
		case call == "", strings.HasPrefix(call, "wg show "),
			strings.HasPrefix(call, "systemctl show "), strings.HasPrefix(call, "systemctl is-"):
		default:
			out = append(out, call)
		}
	}
	return out
}

// TestForward: Forward turns on a hub's forwarding that a start without
// wglink left off, for IPv4 and, for a hub with an IPv6 address, IPv6, and
// changes nothing else: no file in the config directory (config, key,
// backups) or of systemd's, no command that changes anything but the two
// sysctls. A second run does nothing new. The node's lock is free again
// once it is done.
func TestForward(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		for _, userland := range nodetest.Userlands() {
			for _, ipv6 := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/ipv6=%v", name, userland, ipv6), func(t *testing.T) {
					nodetest.NeedStubs(t, shell)
					nodetest.NeedStubbedIP(t, shell)
					f := nodetest.NewIn(t, shell, 0, userland)
					f.LockWait(0)
					hub := renderedHub(ipv6)
					n, have := startedByHand(t, f, hub)
					before, log := nodeFiles(t, f), f.Log()

					if err := n.Forward(ctx, "wg-lab", hub, have); err != nil {
						t.Fatal(err)
					}
					want6 := map[bool]string{false: "0", true: "1"}[ipv6]
					if got4, got6 := f.Forwarding("wg-lab", "ipv4"), f.Forwarding("wg-lab", "ipv6"); got4 != "1" || got6 != want6 {
						t.Errorf("forwarding %q, IPv6 %q; want 1, %s", got4, got6, want6)
					}
					if now := nodeFiles(t, f); !maps.Equal(now, before) {
						t.Errorf("files changed:\nbefore %v\nafter  %v", before, now)
					}
					if ran := changing(strings.TrimPrefix(f.Log(), log)); len(ran) > 0 {
						t.Errorf("ran commands that change things: %q", ran)
					}
					facts, err := n.Probe(ctx, []string{"wg-lab"})
					if err != nil {
						t.Fatal(err)
					}
					if got := facts.Ifaces["wg-lab"].Forwarding["ipv4"]; got != ForwardOn {
						t.Errorf("probe after: %v", got)
					}

					// Again, at once (the lock is free): nothing new.
					if err := n.Forward(ctx, "wg-lab", hub, have); err != nil {
						t.Fatalf("a second time: %v", err)
					}
					if now := nodeFiles(t, f); !maps.Equal(now, before) {
						t.Errorf("files changed the second time")
					}
					if got4, got6 := f.Forwarding("wg-lab", "ipv4"), f.Forwarding("wg-lab", "ipv6"); got4 != "1" || got6 != want6 {
						t.Errorf("the second time: forwarding %q, IPv6 %q", got4, got6)
					}
				})
			}
		}
	}
}

// TestForwardOnlyAsPlanned: the node turns forwarding on only while it
// holds the config wglink planned from and the interface is up as a
// WireGuard interface. Otherwise it says the node isn't as planned
// (StaleError) and changes nothing.
func TestForwardOnlyAsPlanned(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			nodetest.NeedStubbedIP(t, shell)
			hub := renderedHub(false)
			for _, c := range []struct {
				name string
				prep func(f *nodetest.Fake)
			}{
				{"config edited since", func(f *nodetest.Fake) {
					f.WriteFile("wg-lab.conf", strings.Replace(readFile(f.Dir, "wg-lab.conf"), "51820", "51821", 1))
				}},
				{"config gone", func(f *nodetest.Fake) { os.Remove(filepath.Join(f.Dir, "wg-lab.conf")) }},
				{"interface down", func(f *nodetest.Fake) { f.WgQuick("down", "wg-lab") }},
				{"a link of another kind", func(f *nodetest.Fake) { f.SetLink("wg-lab", "bridge") }},
			} {
				t.Run(c.name, func(t *testing.T) {
					f := nodetest.New(t, shell, 0)
					n, have := startedByHand(t, f, hub)
					c.prep(f)
					fwd := f.Forwarding("wg-lab", "ipv4")
					before, log := nodeFiles(t, f), f.Log()
					err := n.Forward(ctx, "wg-lab", hub, have)
					var stale *StaleError
					if !errors.As(err, &stale) {
						t.Errorf("err = %v, want a StaleError", err)
					}
					if got := f.Forwarding("wg-lab", "ipv4"); got != fwd {
						t.Errorf("forwarding %q, was %q", got, fwd)
					}
					if now := nodeFiles(t, f); !maps.Equal(now, before) {
						t.Errorf("files changed")
					}
					if ran := changing(strings.TrimPrefix(f.Log(), log)); len(ran) > 0 {
						t.Errorf("ran %q", ran)
					}
				})
			}
		})
	}
}

// TestForwardRefuses: what Forward is given is checked before anything
// runs on the node: a name wglink creates, a hub's config in the form it
// writes, and the node's config in the form the probe sends, the same one.
func TestForwardRefuses(t *testing.T) {
	hub := renderedHub(false)
	have := wgconf.Public(hub)
	hooks, _ := wgconf.Parse(hub)
	hooks.ForwardHooks = true
	for _, c := range []struct {
		name         string
		iface        string
		config, have []byte
	}{
		{"not a hub", "wg-lab", rendered(false), wgconf.Public(rendered(false))},
		{"a hub whose PostUp lines turn it on", "wg-lab", wgconf.Render(hooks), wgconf.Public(wgconf.Render(hooks))},
		{"all", "all", hub, have},
		{"default", "default", hub, have},
		{"a leading hyphen", "-wg", hub, have},
		{"a dot", "wg.lab", hub, have},
		{"no config reported", "wg-lab", hub, nil},
		{"a reported config not in the public form", "wg-lab", hub, append([]byte("PrivateKey = x\n"), have...)},
		{"another config reported", "wg-lab", hub, wgconf.Public(renderedHub(true))},
		{"a config not in wglink's form", "wg-lab", append(slices.Clone(hub), "PostUp = true\n"...), have},
	} {
		t.Run(c.name, func(t *testing.T) {
			ran := false
			n := Node{Runner: runnerFunc(func() { ran = true }), Service: "none"}
			if err := n.Forward(ctx, c.iface, c.config, c.have); err == nil {
				t.Error("took it")
			}
			if ran {
				t.Error("ran a script")
			}
		})
	}
}

// runnerFunc is a runner that only notes that it was asked to run.
type runnerFunc func()

func (r runnerFunc) Run(context.Context, []string, []byte) ([]byte, error) {
	r()
	return nil, errors.New("not run")
}

func (r runnerFunc) String() string { return "test" }

// TestForwardKilled: a kill -9 in the middle leaves nothing to clean up,
// since the script writes no file, and nothing locked once what it was
// running has ended; the next run turns forwarding on.
func TestForwardKilled(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			nodetest.NeedStubbedIP(t, shell)
			f := nodetest.New(t, shell, 0)
			needFlock(t, &env{Fake: f})
			hub := renderedHub(false)
			n, have := startedByHand(t, f, hub)
			f.LockWait(0)
			before := nodeFiles(t, f)
			// Held in awk, which reads the config there (public), with the
			// lock taken.
			hold := f.HoldTool("awk")
			s := &started{f: f}
			Node{Runner: s, Dir: f.Dir, Service: "none"}.Forward(ctx, "wg-lab", hub, have)
			hold.Reached()
			s.run.Signal(syscall.SIGKILL)
			for start := time.Now(); !s.run.Ended(); time.Sleep(5 * time.Millisecond) {
				if time.Since(start) > 20*time.Second {
					t.Fatal("the shell outlived SIGKILL")
				}
			}
			hold.Release()
			s.run.Wait()
			if now := nodeFiles(t, f); !maps.Equal(now, before) {
				t.Errorf("files changed")
			}
			if got := f.Forwarding("wg-lab", "ipv4"); got != "0" {
				t.Errorf("forwarding %q", got)
			}
			// The killed shell's awk ends a moment after the hold lets it go.
			var err error
			for start := time.Now(); time.Since(start) < 20*time.Second; time.Sleep(20 * time.Millisecond) {
				if err = n.Forward(ctx, "wg-lab", hub, have); err == nil {
					break
				}
			}
			if err != nil || f.Forwarding("wg-lab", "ipv4") != "1" {
				t.Errorf("the next run: %v, forwarding %q", err, f.Forwarding("wg-lab", "ipv4"))
			}
		})
	}
}

// TestForwardBesideAWaitingChange: a change that waits for its
// confirmation stays as it is, pending file, backup, script and timer, and
// the timer still undoes it (CF-05, CF-06). Plan settles such a change
// with a write, which turns forwarding on itself; this is for a change
// that came between plan and apply.
func TestForwardBesideAWaitingChange(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			nodetest.NeedStubbedIP(t, shell)
			e := setup(t, shell, "systemd")
			e.n.EnsureKey(ctx, "wg-lab")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: renderedHub(false)}); err != nil {
				t.Fatal(err)
			}
			confirmed := readFile(e.Dir, "wg-lab.conf")
			hub := bytes.Replace(renderedHub(false), []byte("51820"), []byte("51821"), 1)
			have, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: hub, Revert: time.Minute})
			if err != nil {
				t.Fatal(err)
			}
			// Turned off by someone since.
			put(t, filepath.Join(e.Sysctl, "net/ipv4/conf/wg-lab/forwarding"), "0\n")
			before := nodeFiles(t, e.Fake)
			if pendingOf(t, e) != PendingArmed || !e.Timer("wg-lab") {
				t.Fatal("no change waits")
			}
			if err := e.n.Forward(ctx, "wg-lab", hub, have); err != nil {
				t.Fatal(err)
			}
			if e.Forwarding("wg-lab", "ipv4") != "1" {
				t.Error("forwarding is off")
			}
			if now := nodeFiles(t, e.Fake); !maps.Equal(now, before) {
				t.Errorf("files changed")
			}
			if pendingOf(t, e) != PendingArmed || !e.Timer("wg-lab") {
				t.Error("the change no longer waits, or its timer is gone")
			}
			e.FireRevert("wg-lab")
			if got := readFile(e.Dir, "wg-lab.conf"); got != confirmed {
				t.Errorf("the timer didn't put the confirmed config back:\n%s", got)
			}
			if pendingOf(t, e) != NotPending || e.Forwarding("wg-lab", "ipv4") != "1" {
				t.Errorf("after the timer: %v, forwarding %q", pendingOf(t, e), e.Forwarding("wg-lab", "ipv4"))
			}
		})
	}
}

// TestForwardScriptRefusesReservedNames: forward.sh refuses "all",
// "default" and "interfaces" by its own check, before it takes the lock or
// asks wg anything. "all" and "default" are Linux's sysctl directories for
// the whole machine: forwarding turned on there is turned on for every
// interface, or for each one made from then on. Forward refuses those
// names before any script runs (checkNewIface), so this runs the script
// itself, on a fake where it would otherwise go through: a WireGuard link
// of that name is up, with the config wglink planned from.
func TestForwardScriptRefusesReservedNames(t *testing.T) {
	hub := renderedHub(true)
	for name, shell := range nodetest.Shells(t) {
		for _, iface := range []string{"all", "default", "interfaces"} {
			t.Run(name+"/"+iface, func(t *testing.T) {
				nodetest.NeedStubbedIP(t, shell)
				f := nodetest.New(t, shell, 0)
				f.SetUp(iface, false)
				f.WriteFile(iface+".conf", string(hub))
				n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
				before := f.Log()
				out, err := n.run(ctx, "forward", map[string]string{"WG_IFACE": iface, "WG_FORWARD": "ipv4 ipv6", "WG_HAVE": string(wgconf.Public(hub))})
				if err == nil || !strings.Contains(err.Error(), "invalid interface name") {
					t.Errorf("forward.sh for %s: %v, want it refused as an invalid interface name", iface, err)
				}
				if len(out) > 0 {
					t.Errorf("forward.sh for %s printed %q", iface, out)
				}
				for _, family := range []string{"ipv4", "ipv6"} {
					if got := f.Forwarding(iface, family); got != "0" {
						t.Errorf("%s's %s forwarding = %q, want 0 as it was", iface, family, got)
					}
				}
				if log := f.Log(); log != before {
					t.Errorf("forward.sh for %s ran:\n%s", iface, log[len(before):])
				}
			})
		}
	}
}
