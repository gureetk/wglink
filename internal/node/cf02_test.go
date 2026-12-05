package node

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/wgconf"
)

// Tests for CF-02: the scripts act only on what is wglink's. A name is
// wglink's on a node if the config of that name there has wglink's marker,
// and a link is taken down, deleted or loaded only if wg lists it as a
// WireGuard interface.

// changes are the stub calls that take a link down, delete it, load a
// config into it, or change its unit. None may run for a link that isn't
// wglink's.
var changes = []string{
	"wg-quick down", "wg-quick up", "wg-quick strip", "wg syncconf", "wg set",
	"systemctl enable", "systemctl restart", "systemctl start", "systemctl disable", "systemd-run",
}

// snapshot is every file in the fake's config directory with its content,
// so that a test can tell that a refused call left all of them alone.
func snapshot(t testing.TB, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, e := range entries {
		lines = append(lines, e.Name()+": "+readFile(dir, e.Name()))
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// untouched checks that a refused call ran none of the commands in changes,
// left the files as they were in before, and left the link up.
func untouched(t *testing.T, e *env, link, before string) {
	t.Helper()
	for _, cmd := range changes {
		if strings.Contains(e.Log(), cmd) {
			t.Errorf("ran %q:\n%s", cmd, e.Log())
		}
	}
	if got := snapshot(t, e.Dir); got != before {
		t.Errorf("files changed:\n%s\nbefore:\n%s", got, before)
	}
	if !e.Up(link) {
		t.Errorf("%s is gone", link)
	}
	if e.Timer(link) {
		t.Errorf("a revert timer is armed for %s", link)
	}
}

// eachShell runs a test under every shell, for each way a node starts
// interfaces. fresh makes a new fake node of that kind.
func eachShell(t *testing.T, fn func(t *testing.T, fresh func(t *testing.T) *env)) {
	for name, shell := range nodetest.Shells(t) {
		for _, service := range []string{"none", "systemd"} {
			t.Run(name+"/"+service, func(t *testing.T) {
				nodetest.NeedStubs(t, shell)
				fn(t, func(t *testing.T) *env { return setup(t, shell, service) })
			})
		}
	}
}

// TestWriteLeavesForeignInterface: wg-lab runs, as a WireGuard interface,
// but has no config in the config directory, so wglink didn't set it up
// (systemd-networkd, NetworkManager, or wg-quick with a config elsewhere).
// Before, write.sh installed its config, enabled the unit, and then took
// the running interface down to start its own (restart) or loaded its
// peers into it (live). Now it refuses before it changes anything, and
// only --adopt takes the interface over.
func TestWriteLeavesForeignInterface(t *testing.T) {
	eachShell(t, func(t *testing.T, fresh func(t *testing.T) *env) {
		for _, mode := range []wgconf.Change{wgconf.Restart, wgconf.Live} {
			for _, active := range []bool{false, true} {
				name := map[wgconf.Change]string{wgconf.Restart: "restart", wgconf.Live: "live"}[mode]
				if active {
					name += ", unit active"
				}
				t.Run(name, func(t *testing.T) {
					e := fresh(t)
					if _, _, err := e.n.EnsureKey(ctx, "wg-lab"); err != nil {
						t.Fatal(err)
					}
					e.SetUp("wg-lab", active)
					before := snapshot(t, e.Dir)
					revert := time.Duration(0)
					if e.n.Service == "systemd" {
						revert = time.Minute
					}
					_, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false), Mode: mode, Revert: revert})
					if err == nil || !strings.Contains(err.Error(), "--adopt") || !strings.Contains(err.Error(), "wg-lab") {
						t.Errorf("Write took over a running wg-lab it didn't set up, or didn't say how to: %v", err)
					}
					untouched(t, e, "wg-lab", before)
				})
			}
		}
		// Control: with --adopt, replacing it is what was asked for.
		t.Run("adopt", func(t *testing.T) {
			e := fresh(t)
			e.n.EnsureKey(ctx, "wg-lab")
			e.SetUp("wg-lab", false)
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false), Adopt: true}); err != nil {
				t.Fatalf("Write with Adopt: %v", err)
			}
			if !e.Up("wg-lab") || !wgconf.IsManaged([]byte(readFile(e.Dir, "wg-lab.conf"))) {
				t.Errorf("after Write with Adopt: up %v, config:\n%s", e.Up("wg-lab"), readFile(e.Dir, "wg-lab.conf"))
			}
			// The foreign one was taken down first.
			want := "wg-quick down wg-lab\nwg-quick up wg-lab\n"
			if e.n.Service == "systemd" {
				want = "wg-quick down wg-lab\nsystemctl show -p InvocationID --value wg-quick@wg-lab.service\nsystemctl reset-failed wg-quick@wg-lab.service\nsystemctl restart wg-quick@wg-lab.service\n"
			}
			if !strings.Contains(e.Log(), want) {
				t.Errorf("not replaced:\n%s", e.Log())
			}
		})
		// Control: an interface that is down and has no config is new.
		t.Run("new", func(t *testing.T) {
			e := fresh(t)
			e.n.EnsureKey(ctx, "wg-lab")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false)}); err != nil {
				t.Fatalf("Write of a new interface: %v", err)
			}
		})
		// Control: wglink's own interface, running, is written as before.
		t.Run("own", func(t *testing.T) {
			e := fresh(t)
			e.n.EnsureKey(ctx, "wg-lab")
			for _, mode := range []wgconf.Change{wgconf.Restart, wgconf.Live, wgconf.Restart} {
				if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false), Mode: mode}); err != nil {
					t.Fatalf("Write of wglink's own interface: %v", err)
				}
			}
		})
	})
}

// TestWriteLeavesOtherLinks: the name is that of a link that isn't a
// WireGuard interface, as with "iface: eth0". Before, write.sh installed
// its config and enabled the unit before wg-quick refused the link, and
// the config it left behind later had remove.sh delete the link. Now it
// refuses first, whatever config is there, and --adopt doesn't change
// that.
func TestWriteLeavesOtherLinks(t *testing.T) {
	foreign := "[Interface]\nPrivateKey = priv00000000000000000000000000000000000009A=\n"
	eachShell(t, func(t *testing.T, fresh func(t *testing.T) *env) {
		for _, kind := range []string{"veth", "tun"} {
			for _, c := range []struct {
				name, conf string
				adopt      bool
			}{
				{"no config", "", false},
				{"no config, adopt", "", true},
				{"a config of wglink's", string(rendered(false)), false},
				{"a config of wglink's, adopt", string(rendered(false)), true},
				{"another config, adopt", foreign, true},
			} {
				for _, mode := range []wgconf.Change{wgconf.Restart, wgconf.Live} {
					name := kind + "/" + c.name + map[wgconf.Change]string{wgconf.Restart: "/restart", wgconf.Live: "/live"}[mode]
					t.Run(name, func(t *testing.T) {
						e := fresh(t)
						if _, _, err := e.n.EnsureKey(ctx, "eth0"); err != nil {
							t.Fatal(err)
						}
						if c.conf != "" {
							e.WriteFile("eth0.conf", c.conf)
						}
						e.SetLink("eth0", kind)
						before := snapshot(t, e.Dir)
						_, err := e.n.Write(ctx, Write{Iface: "eth0", Config: rendered(false), Mode: mode, Adopt: c.adopt})
						if err == nil || !strings.Contains(err.Error(), "isn't a WireGuard interface") {
							t.Errorf("Write to eth0, a %s link: %v", kind, err)
						}
						untouched(t, e, "eth0", before)
					})
				}
			}
		}
	})
}

// TestWriteWhenWgCantList: wg can't list its interfaces, so the node can't
// tell whether a running wg-lab is WireGuard's. write.sh then leaves it
// alone, even with wglink's own config there and with --adopt.
func TestWriteWhenWgCantList(t *testing.T) {
	eachShell(t, func(t *testing.T, fresh func(t *testing.T) *env) {
		e := fresh(t)
		e.n.EnsureKey(ctx, "wg-lab")
		if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false)}); err != nil {
			t.Fatal(err)
		}
		e.WriteStub("cant-list", "")
		os.Remove(filepath.Join(e.Stub, "log"))
		before := snapshot(t, e.Dir)
		for _, adopt := range []bool{false, true} {
			_, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true), Mode: wgconf.Live, Adopt: adopt})
			if err == nil || !strings.Contains(err.Error(), "couldn't tell whether wg-lab") {
				t.Errorf("Write (adopt %v) while wg can't list interfaces: %v", adopt, err)
			}
			untouched(t, e, "wg-lab", before)
		}
	})
}

// TestRemoveLeavesOtherLinks: the config is wglink's, but the link of that
// name isn't a WireGuard interface. That is what a write to "iface: tun0"
// left behind before write.sh checked the link: it failed at load with its
// config in place, and once the name was corrected, the "interface
// renamed" removal ran "ip link del" on the link. Now Remove deletes
// wglink's files, leaves the link and doesn't stop the unit, and says so.
func TestRemoveLeavesOtherLinks(t *testing.T) {
	eachShell(t, func(t *testing.T, fresh func(t *testing.T) *env) {
		for _, kind := range []string{"tun", "veth"} {
			t.Run(kind, func(t *testing.T) {
				e := fresh(t)
				e.n.EnsureKey(ctx, "tun0")
				e.WriteFile("tun0.conf", string(rendered(true)))
				e.WriteFile("tun0.conf.prev", string(rendered(false)))
				e.WriteFile("tun0.psk.nas", pubOf1+"\n")
				e.WriteFile("other.conf", "[Interface]\n")
				e.SetLink("tun0", kind)
				os.Remove(filepath.Join(e.Stub, "log"))
				kept, err := e.n.Remove(ctx, "tun0")
				if err != nil || !kept {
					t.Errorf("Remove = %v, %v; want it to say it kept the link", kept, err)
				}
				if !e.Up("tun0") {
					t.Errorf("Remove deleted tun0, which is a %s link, not WireGuard", kind)
				}
				for _, cmd := range []string{"wg-quick down", "--now", "systemctl stop wg-quick", "systemctl restart"} {
					if strings.Contains(e.Log(), cmd) {
						t.Errorf("Remove ran %q:\n%s", cmd, e.Log())
					}
				}
				if got := snapshot(t, e.Dir); got != "other.conf: [Interface]\n" {
					t.Errorf("left in the config directory:\n%s", got)
				}
				if e.n.Service == "systemd" && !strings.Contains(e.Log(), "systemctl disable --quiet wg-quick@tun0.service\n") {
					t.Errorf("the unit stays enabled:\n%s", e.Log())
				}
			})
		}
	})
}

// TestRemoveAsksAgainBeforeItDeletes: remove.sh asks wg twice whether the
// link is a WireGuard interface: at its start, and again right before
// "ip link del", once the unit is disabled and wg-quick down was tried.
// Here the link changes kind between the two: the removal waits in
// "systemctl disable", and meanwhile the WireGuard interface goes and
// another link takes its name. The removal must leave that link alone and
// say so. Without the second question it deleted the link.
func TestRemoveAsksAgainBeforeItDeletes(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			e := setup(t, shell, "systemd") // the removal is held in systemctl
			if _, _, err := e.n.EnsureKey(ctx, "wg-lab"); err != nil {
				t.Fatal(err)
			}
			e.WriteFile("wg-lab.conf", string(rendered(true)))
			e.SetUp("wg-lab", false) // up, but not through its unit
			hold := e.Hold("disable")
			type result struct {
				kept bool
				err  error
			}
			done := make(chan result, 1)
			go func() {
				kept, err := e.n.Remove(ctx, "wg-lab")
				done <- result{kept, err}
			}()
			hold.Reached()
			e.SetLink("wg-lab", "veth")
			hold.Release()
			r := <-done
			if !e.Up("wg-lab") {
				t.Errorf("the removal deleted a link that was no longer a WireGuard interface")
			}
			if r.err != nil || !r.kept {
				t.Errorf("Remove = %v, %v; want it to say it kept the link", r.kept, r.err)
			}
			if got := snapshot(t, e.Dir); got != "" {
				t.Errorf("left in the config directory:\n%s", got)
			}
		})
	}
}

// TestRemoveNeedsWglinksConfig: without a config that has wglink's marker,
// nothing says the name is wglink's, so Remove refuses and touches
// nothing: not the link, WireGuard or not, not the unit, and not a key
// file of that name, which another setup may use. Before, it stopped the
// unit, deleted the link and the key file.
func TestRemoveNeedsWglinksConfig(t *testing.T) {
	eachShell(t, func(t *testing.T, fresh func(t *testing.T) *env) {
		for _, c := range []struct{ name, kind, conf, want string }{
			{"WireGuard, no config", "wireguard", "", "there is no "},
			{"tun, no config", "tun", "", "there is no "},
			{"no link, no config", "", "", "there is no "},
			{"WireGuard, another config", "wireguard", "[Interface]\n", "not written by wglink"},
			{"tun, another config", "tun", "[Interface]\n", "not written by wglink"},
		} {
			t.Run(c.name, func(t *testing.T) {
				e := fresh(t)
				e.WriteFile("wg0.key", "priv00000000000000000000000000000000000009A=\n")
				e.WriteFile("wg0.psk.nas", pubOf1+"\n")
				if c.conf != "" {
					e.WriteFile("wg0.conf", c.conf)
				}
				if c.kind != "" {
					e.SetLink("wg0", c.kind)
					e.SetUp("wg0", true)
				}
				before := snapshot(t, e.Dir)
				kept, err := e.n.Remove(ctx, "wg0")
				if err == nil || kept || !strings.Contains(err.Error(), c.want) {
					t.Errorf("Remove = %v, %v; want an error with %q", kept, err, c.want)
				}
				if strings.Contains(e.Log(), "systemctl") || strings.Contains(e.Log(), "wg-quick") {
					t.Errorf("Remove ran:\n%s", e.Log())
				}
				if got := snapshot(t, e.Dir); got != before {
					t.Errorf("files changed:\n%s\nbefore:\n%s", got, before)
				}
				if c.kind != "" && !e.Up("wg0") {
					t.Error("Remove deleted wg0")
				}
			})
		}
	})
}

// TestRemoveWhenWgCantList: with wglink's config there, and a link that wg
// can't say is WireGuard's, Remove refuses and leaves link and files, so
// that no interface is left running without its files. Without a link it
// has only files to delete.
func TestRemoveWhenWgCantList(t *testing.T) {
	eachShell(t, func(t *testing.T, fresh func(t *testing.T) *env) {
		e := fresh(t)
		e.n.EnsureKey(ctx, "wg-lab")
		if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false)}); err != nil {
			t.Fatal(err)
		}
		e.WriteStub("cant-list", "")
		os.Remove(filepath.Join(e.Stub, "log"))
		before := snapshot(t, e.Dir)
		if kept, err := e.n.Remove(ctx, "wg-lab"); err == nil || kept || !strings.Contains(err.Error(), "couldn't tell whether wg-lab") {
			t.Errorf("Remove = %v, %v", kept, err)
		}
		untouched(t, e, "wg-lab", before)
		e.SetDown("wg-lab")
		if kept, err := e.n.Remove(ctx, "wg-lab"); err != nil || kept {
			t.Errorf("Remove with the link gone = %v, %v", kept, err)
		}
		if got := snapshot(t, e.Dir); got != "" {
			t.Errorf("left in the config directory:\n%s", got)
		}
	})
}

// TestRemoveWithoutWgQuick: a node that lost wg-quick still gets wglink's
// interface removed, by "ip link del", and only because wg lists it.
func TestRemoveWithoutWgQuick(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			e := setup(t, shell, "none")
			e.n.EnsureKey(ctx, "wg-lab")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false)}); err != nil {
				t.Fatal(err)
			}
			e.Uninstall("wg-quick")
			if kept, err := e.n.Remove(ctx, "wg-lab"); err != nil || kept {
				t.Errorf("Remove = %v, %v", kept, err)
			}
			if e.Up("wg-lab") || snapshot(t, e.Dir) != "" {
				t.Errorf("wg-lab left: up %v, files:\n%s", e.Up("wg-lab"), snapshot(t, e.Dir))
			}

			// Without wg too, nothing says the link is WireGuard's.
			e = setup(t, shell, "none")
			e.n.EnsureKey(ctx, "wg-lab")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false)}); err != nil {
				t.Fatal(err)
			}
			e.Uninstall("wg", "wg-quick")
			before := snapshot(t, e.Dir)
			if kept, err := e.n.Remove(ctx, "wg-lab"); err == nil || kept || !strings.Contains(err.Error(), "couldn't tell whether wg-lab") {
				t.Errorf("Remove without wg = %v, %v", kept, err)
			}
			if !e.Up("wg-lab") || snapshot(t, e.Dir) != before {
				t.Errorf("without wg, Remove changed things: up %v, files:\n%s", e.Up("wg-lab"), snapshot(t, e.Dir))
			}
		})
	}
}

// TestProbeLinkKinds: for each interface asked about, the probe says
// whether a link of that name exists and whether wg lists it; for each
// config of wglink's, whether its name is that of some other kind of link.
func TestProbeLinkKinds(t *testing.T) {
	eachShell(t, func(t *testing.T, fresh func(t *testing.T) *env) {
		e := fresh(t)
		e.SetUp("wg-own", false)
		e.WriteFile("wg-own.conf", string(rendered(false)))
		e.SetUp("wg-foreign", false)
		e.SetLink("eth0", "veth")
		e.WriteFile("eth0.conf", string(rendered(false)))
		e.SetLink("tun0", "tun")
		// Part of a WireGuard interface's name isn't that interface.
		e.SetLink("wg", "tun")
		e.SetLink("own", "tun")
		e.SetLink("g-ow", "tun")
		e.WriteFile("wg-down.conf", string(rendered(false)))
		e.WriteFile("-x.conf", string(rendered(false)))
		ifaces := []string{"wg-own", "wg-foreign", "eth0", "tun0", "wg", "own", "g-ow", "wg-down", "wg-none"}
		f, err := e.n.Probe(ctx, ifaces)
		if err != nil {
			t.Fatal(err)
		}
		type seen struct {
			up   bool
			link LinkKind
			conf ConfState
		}
		for iface, want := range map[string]seen{
			"wg-own":     {true, LinkWireGuard, ConfManaged},
			"wg-foreign": {true, LinkWireGuard, ConfNone},
			"eth0":       {true, LinkOther, ConfManaged},
			"tun0":       {true, LinkOther, ConfNone},
			"wg":         {true, LinkOther, ConfNone},
			"own":        {true, LinkOther, ConfNone},
			"g-ow":       {true, LinkOther, ConfNone},
			"wg-down":    {false, LinkUnknown, ConfManaged},
			"wg-none":    {false, LinkUnknown, ConfNone},
		} {
			i := f.Ifaces[iface]
			if i == nil {
				t.Errorf("no %s in the probe", iface)
				continue
			}
			if got := (seen{i.Up, i.Link, i.Conf}); got != want {
				t.Errorf("%s: %+v, want %+v", iface, got, want)
			}
		}
		if len(f.OtherLinks) != 1 || !f.OtherLinks["eth0"] {
			t.Errorf("OtherLinks = %v, want eth0 alone", f.OtherLinks)
		}

		// wg can't list its interfaces: no link is known to be WireGuard's.
		e.WriteStub("cant-list", "")
		f, err = e.n.Probe(ctx, ifaces)
		if err != nil {
			t.Fatal(err)
		}
		for _, iface := range []string{"wg-own", "wg-foreign", "eth0", "tun0", "wg"} {
			if i := f.Ifaces[iface]; i == nil || !i.Up || i.Link != LinkUnknown || i.LivePub != "" {
				t.Errorf("%s while wg can't list interfaces: %+v", iface, i)
			}
		}
		if len(f.OtherLinks) != 0 {
			t.Errorf("OtherLinks = %v while wg can't list interfaces", f.OtherLinks)
		}
	})
}

// TestProbeLinkValues: what a node says about a link is read strictly. A
// kind other than "wireguard" never makes a link wglink's, and a config
// state other than the two the script prints doesn't read as "no config",
// for which wglink would plan a new interface.
func TestProbeLinkValues(t *testing.T) {
	probe := func(lines string) (*Facts, error) {
		return parseProbe([]byte("@probe 1\n@uid 0\n@iface wg-lab\n" + lines + "@end\n"))
	}
	for arg, want := range map[string]LinkKind{
		"wireguard": LinkWireGuard, "other": LinkOther, "unknown": LinkUnknown,
		"": LinkUnknown, "Wireguard": LinkUnknown, "wireguard ": LinkUnknown, "wireguard x": LinkUnknown, "tun": LinkUnknown,
	} {
		f, err := probe("@up\n@link " + arg + "\n")
		if err != nil {
			t.Errorf("@link %q: %v", arg, err)
			continue
		}
		if i := f.Ifaces["wg-lab"]; !i.Up || i.Link != want {
			t.Errorf("@link %q: up %v, link %v, want %v", arg, i.Up, i.Link, want)
		}
	}
	if f, err := probe("@up\n"); err != nil || f.Ifaces["wg-lab"].Link != LinkUnknown {
		t.Errorf("@up without @link: %v", err)
	}
	for _, arg := range []string{"", "Managed", "managed ", "none", "foreign", "managed\tx"} {
		if _, err := probe("@conf " + arg + "\n"); err == nil || !strings.Contains(err.Error(), "unknown config state") {
			t.Errorf("@conf %q: %v", arg, err)
		}
	}
	for arg, want := range map[string]ConfState{"managed": ConfManaged, "unmanaged": ConfUnmanaged} {
		if f, err := probe("@conf " + arg + "\n"); err != nil || f.Ifaces["wg-lab"].Conf != want {
			t.Errorf("@conf %q: %v", arg, err)
		}
	}
}

// TestRevertLeavesOtherLinks: the timer that undoes an unconfirmed change
// is armed only by a write that has checked the link, and takes a link
// down only by stopping or restarting the unit, which runs wg-quick, and
// wg-quick refuses a link that isn't WireGuard's. So if the interface is
// gone and another kind of link has its name by the time the timer fires,
// that link stays.
func TestRevertLeavesOtherLinks(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		for _, changed := range []bool{false, true} {
			what := map[bool]string{false: "a new interface", true: "a changed interface"}[changed]
			t.Run(name+"/"+what, func(t *testing.T) {
				nodetest.NeedStubs(t, shell)
				e := setup(t, shell, "systemd")
				e.n.EnsureKey(ctx, "wg-lab")
				if changed {
					if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false)}); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: renderedHub(false), Revert: time.Minute}); err != nil {
					t.Fatal(err)
				}
				// The unit still counts as active, as a oneshot unit does.
				if err := os.Remove(filepath.Join(e.Stub, "up", "wg-lab")); err != nil {
					t.Fatal(err)
				}
				e.SetLink("wg-lab", "tun")
				os.Remove(filepath.Join(e.Stub, "log"))
				e.FireRevert("wg-lab")
				if !e.Up("wg-lab") {
					t.Errorf("the timer deleted wg-lab, now a tun link:\n%s", e.Log())
				}
				if strings.Contains(e.Log(), "ip link del") {
					t.Errorf("the timer ran ip link del:\n%s", e.Log())
				}
				if conf := readFile(e.Dir, "wg-lab.conf"); changed != (conf != "") {
					t.Errorf("after the timer, wg-lab.conf:\n%s", conf)
				}
			})
		}
	}
}
