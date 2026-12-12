package node

import (
	"bufio"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
)

// CF-10: what status.sh reports, under every shell: no ping, the dump read
// after the pings, a link that isn't WireGuard, an interface wg can't show,
// a list wg can't give, names wglink doesn't read, and a change that waits
// for its confirmation.

// statusLab is a node with wglink's wg-lab up and its config written; its
// one peer is at 10.99.0.2.
func statusLab(t *testing.T, shell []string) *env {
	t.Helper()
	nodetest.NeedStubbedIP(t, shell)
	e := setup(t, shell, "none")
	if _, _, err := e.n.EnsureKey(ctx, "wg-lab"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false)}); err != nil {
		t.Fatal(err)
	}
	e.WriteStub("now", "1700000100\n")
	e.WriteStub("handshake", "1699999500\n") // 10 minutes before
	return e
}

var toNas = PingTarget{"wg-lab", netip.MustParseAddr("10.99.0.2")}

func TestStatusScript(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			t.Run("no ping", func(t *testing.T) {
				e := statusLab(t, shell)
				e.Uninstall("ping")
				st, err := e.n.Status(ctx, []string{"wg-lab"}, []PingTarget{toNas})
				if err != nil {
					t.Fatal(err)
				}
				if !st.NoPing || len(st.Pings) != 0 || !st.Ifaces["wg-lab"].Up {
					t.Errorf("status = %+v, pings %v", st, st.Pings)
				}
				// Without pings to make, nothing is said of ping.
				if st, _ := e.n.Status(ctx, []string{"wg-lab"}, nil); st == nil || st.NoPing {
					t.Errorf("status without pings = %+v", st)
				}
			})
			t.Run("dump after the pings", func(t *testing.T) {
				e := statusLab(t, shell)
				e.SetTool("ping", "#!/bin/sh\ncat \"$STUB/now\" > \"$STUB/handshake\"\nexit 1\n")
				st, err := e.n.Status(ctx, []string{"wg-lab"}, []PingTarget{toNas})
				if err != nil {
					t.Fatal(err)
				}
				lab := st.Ifaces["wg-lab"]
				if p, ok := st.Pings[toNas]; !ok || p.OK || len(lab.Peers) != 1 || lab.Peers[0].Handshake.Unix() != 1700000100 {
					t.Errorf("ping %+v %v, wg-lab %+v", p, ok, lab)
				}
			})
			t.Run("a link that isn't WireGuard", func(t *testing.T) {
				e := statusLab(t, shell)
				e.SetLink("wg-lab", "veth")
				st, err := e.n.Status(ctx, []string{"wg-lab"}, nil)
				if err != nil {
					t.Fatal(err)
				}
				if lab := st.Ifaces["wg-lab"]; lab.Up || !lab.Other || lab.Unread || lab.Config == nil {
					t.Errorf("wg-lab = %+v", lab)
				}
			})
			t.Run("wg can't show it", func(t *testing.T) {
				e := statusLab(t, shell)
				e.WriteStub("cant-list", "")
				e.SetLink("wg-lab", "tun")
				st, err := e.n.Status(ctx, []string{"wg-lab"}, nil)
				if err != nil {
					t.Fatal(err)
				}
				if lab := st.Ifaces["wg-lab"]; !lab.Up || lab.Other || !lab.Unread || len(lab.Peers) != 0 {
					t.Errorf("wg-lab = %+v", lab)
				}
				// A WireGuard interface wg shows by name is read, though
				// wg can't list them.
				e.SetLink("wg-lab", "wireguard")
				st, err = e.n.Status(ctx, []string{"wg-lab"}, nil)
				if err != nil {
					t.Fatal(err)
				}
				if lab := st.Ifaces["wg-lab"]; !lab.Up || lab.Unread || len(lab.Peers) != 1 {
					t.Errorf("wg-lab, listed by name = %+v", lab)
				}
			})
			t.Run("wg can't list", func(t *testing.T) {
				e := statusLab(t, shell)
				e.SetUp("wg0", false)
				e.WriteStub("cant-list", "")
				st, err := e.n.Status(ctx, AllInterfaces, nil)
				if err != nil {
					t.Fatal(err)
				}
				if !st.ListFailed || len(st.Ifaces) != 1 || st.Ifaces["wg-lab"] == nil {
					t.Errorf("list failed %v, interfaces %v", st.ListFailed, st.Ifaces)
				}
				// It lists, and says nothing.
				os.Remove(filepath.Join(e.Stub, "cant-list"))
				if st, _ := e.n.Status(ctx, AllInterfaces, nil); st == nil || st.ListFailed || len(st.Ifaces) != 2 {
					t.Errorf("listed: %+v", st)
				}
			})
			t.Run("names wglink doesn't read", func(t *testing.T) {
				e := statusLab(t, shell)
				odd := []string{"*", "-x", "wg@x", "wg?"}
				for _, n := range odd {
					e.SetUp(n, false)
				}
				st, err := e.n.Status(ctx, AllInterfaces, nil)
				if err != nil {
					t.Fatal(err)
				}
				var names []string
				for n, is := range st.Ifaces {
					names = append(names, n)
					if slices.Contains(odd, n) && (!is.Skipped || is.Up || is.Config != nil) {
						t.Errorf("%s = %+v", n, is)
					}
				}
				slices.Sort(names)
				want := append(slices.Clone(odd), "wg-lab")
				slices.Sort(want)
				if !slices.Equal(names, want) {
					// "*" taken as a pattern lists the files here.
					t.Errorf("interfaces = %q, want %q", names, want)
				}
			})
			t.Run("pending", func(t *testing.T) {
				e := statusLab(t, shell)
				e.WriteFile(".wg-lab.pending", "")
				st, err := e.n.Status(ctx, []string{"wg-lab"}, nil)
				if err != nil {
					t.Fatal(err)
				}
				// No systemd here, so no timer: nothing will undo it.
				if lab := st.Ifaces["wg-lab"]; lab.Pending != PendingStale {
					t.Errorf("wg-lab = %+v", lab)
				}
			})
		})
	}
}

// ownWord is a line of status.sh's own: one of wglink's directives.
var ownWord = regexp.MustCompile(`^@(wglist failed|noping|now [0-9]+|iface [^ ]+ (up|down|other|unread|skipped)|forwarding [^ ]+ ipv[46] (0|1|unknown)|config [^ ]+|pending [^ ]+ (armed|stale)|ping [^ ]+ [0-9.]+ (ok [0-9.]+|fail)|end)$`)

// statusWords runs status.sh on the fake with its stderr merged into what
// it sends back, so that anything a tool prints on either stream shows.
func statusWords(t *testing.T, e *env, ifaces, ping string) string {
	t.Helper()
	script, err := build("status", map[string]string{"WG_DIR": e.Dir, "WG_SERVICE": "none", "WG_SYSCTL": sysctlDir, "WG_IFACES": ifaces, "WG_PING": ping})
	if err != nil {
		t.Fatal(err)
	}
	out, err := e.Runner().Run(ctx, []string{"sh", "-s"}, append([]byte("exec 2>&1\n"), script...))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return string(out)
}

// checkOwnWords checks that every line of out is one of wglink's
// directives, or a line of a masked dump or of a config's public form
// under the directive that announces it.
func checkOwnWords(t *testing.T, out string) {
	t.Helper()
	sc := bufio.NewScanner(strings.NewReader(out))
	section := ""
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "@"):
			if !ownWord.MatchString(line) {
				t.Errorf("not one of wglink's directives: %q\n%s", line, out)
			}
			section = line
		case strings.HasPrefix(line, "|"):
			body := line[1:]
			switch {
			case strings.HasPrefix(section, "@iface ") && strings.HasSuffix(section, " up"):
				f := strings.Split(body, "\t")
				if body != "(malformed)" && !(len(f) == 4 && f[0] == "(hidden)") && !(len(f) == 8 && (f[1] == "(set)" || f[1] == "(none)")) {
					t.Errorf("dump line not masked: %q", line)
				}
			case strings.HasPrefix(section, "@config "):
				// public's own output; TestMasking covers its rules.
			default:
				t.Errorf("raw line outside a dump or config: %q (after %q)", line, section)
			}
		default:
			t.Errorf("text that isn't wglink's: %q\n%s", line, out)
		}
	}
	for _, s := range []string{"Unable", "priv0", "Protocol", "Permission", "Device", "No such"} {
		if strings.Contains(out, s) {
			t.Errorf("%q in status.sh's output:\n%s", s, out)
		}
	}
}

// TestStatusSendsOnlyItsOwnWords (CF-03, for what CF-10 added): whatever
// status.sh meets, it sends back only wglink's directives, masked dumps
// and configs' public forms. wg's, ping's and ip's own words stay on the
// node, on either stream: an error of wg's names paths and interfaces,
// and the runner passes a failed script's stderr on to the user. Before
// CF-10, wg's "Unable to list interfaces: Permission denied" and "Unable
// to access interface: Protocol not supported", and awk's "cannot open
// .../-x.conf", went back with the output (Stage 5 sign-off, optional
// suggestion 1).
func TestStatusSendsOnlyItsOwnWords(t *testing.T) {
	// A ping that talks on both streams, and answers only 10.99.0.2.
	const loud = "#!/bin/sh\nfor a; do :; done\necho \"PING Unable to reach $a Permission denied\"\necho \"ping: Device or resource busy\" >&2\n[ \"$a\" = 10.99.0.2 ] || exit 1\necho \"64 bytes from $a: icmp_seq=1 ttl=64 time=0.42 ms\"\n"
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			t.Run("every interface, wg can list", func(t *testing.T) {
				e := statusLab(t, shell)
				e.SetTool("ping", loud)
				for _, n := range []string{"*", "-x", "wg@x", "wg?"} {
					e.SetUp(n, false)
				}
				e.SetLink("wg-vx", "veth")
				e.WriteFile(".wg-lab.pending", "")
				checkOwnWords(t, statusWords(t, e, "*", "wg-lab,10.99.0.2 wg-lab,10.99.0.3"))
			})
			t.Run("every interface, wg can't list", func(t *testing.T) {
				e := statusLab(t, shell)
				e.WriteStub("cant-list", "")
				e.SetTool("ping", loud)
				e.SetLink("wg-vx", "veth")
				out := statusWords(t, e, "*", "wg-lab,10.99.0.2")
				if !strings.Contains(out, "@wglist failed") {
					t.Errorf("no @wglist failed:\n%s", out)
				}
				checkOwnWords(t, out)
			})
			t.Run("by name: other, unread, down, no ping", func(t *testing.T) {
				e := statusLab(t, shell)
				e.Uninstall("ping")
				e.SetLink("wg-vx", "veth")
				out := statusWords(t, e, "wg-lab wg-vx wg-gone", "wg-lab,10.99.0.2")
				if !strings.Contains(out, "@iface wg-vx other") || !strings.Contains(out, "@noping") || !strings.Contains(out, "@iface wg-gone down") {
					t.Errorf("output:\n%s", out)
				}
				checkOwnWords(t, out)
				e.WriteStub("cant-list", "")
				e.SetLink("wg-lab", "tun") // wg can't tell its kind, and can't show it
				out = statusWords(t, e, "wg-lab", "")
				if !strings.Contains(out, "@iface wg-lab unread") {
					t.Errorf("output:\n%s", out)
				}
				checkOwnWords(t, out)
			})
		})
	}
}
