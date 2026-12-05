package engine

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/wgconf"
)

// Tests for CF-02: the marker protects config files only, so an interface
// that runs without a config of wglink's, and a link of another kind under
// the interface's name, need their own checks.

// changed lists what a fake's tools were asked to do that changes an
// interface or a unit.
func changed(f *nodetest.Fake) []string {
	var out []string
	for _, line := range strings.Split(f.Log(), "\n") {
		for _, cmd := range []string{"wg-quick ", "wg syncconf", "wg genkey", "systemctl ", "systemd-run"} {
			if strings.HasPrefix(line, cmd) {
				out = append(out, line)
			}
		}
	}
	return out
}

// files lists what is in a fake's config directory.
func files(t testing.TB, f *nodetest.Fake) []string {
	t.Helper()
	entries, err := os.ReadDir(f.Dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// refused checks that the plan has a problem with every word of want in
// it, that apply refuses it, and that neither changed anything on nodeName.
func refused(t *testing.T, l *lab, yaml string, opts Options, nodeName string, want ...string) {
	t.Helper()
	before := files(t, l.fakes[nodeName])
	s, p := l.plan(yaml, opts)
	if !slices.ContainsFunc(p.Problems, func(problem string) bool {
		return !slices.ContainsFunc(want, func(w string) bool { return !strings.Contains(problem, w) })
	}) {
		t.Errorf("no problem with all of %q:\n%s", want, render(p))
	}
	if err := s.Apply(ctx, p, func(string, ...any) {}); err == nil {
		t.Error("apply went ahead")
	}
	if got := changed(l.fakes[nodeName]); len(got) > 0 {
		t.Errorf("ran on %s: %q", nodeName, got)
	}
	if got := files(t, l.fakes[nodeName]); !slices.Equal(got, before) {
		t.Errorf("files on %s: %v, before %v", nodeName, got, before)
	}
}

// TestUpWithoutConfig: a node already runs wg-lab with no config in
// /etc/wireguard (from systemd-networkd, NetworkManager or
// "wg-quick up /root/vpn/wg-lab.conf"). Before, the plan said "new
// interface" with no warning, and apply replaced that tunnel without
// --adopt.
func TestUpWithoutConfig(t *testing.T) {
	t.Run("without --adopt", func(t *testing.T) {
		l := newLab(t, "pve1", "nas")
		l.fakes["nas"].SetUp("wg-lab", false)
		refused(t, l, labNet, Options{}, "nas", "nas: wg-lab is running there", "--adopt", `"wglink net set lab --iface NAME"`)
		if !l.fakes["nas"].Up("wg-lab") {
			t.Error("wg-lab is gone from nas")
		}
	})
	// --adopt is how to take such an interface over, and the plan says
	// that it replaces one.
	t.Run("with --adopt", func(t *testing.T) {
		l := newLab(t, "pve1", "nas")
		l.fakes["nas"].SetUp("wg-lab", false)
		_, p := l.plan(labNet, Options{Adopt: true})
		if len(p.Problems) > 0 {
			t.Fatalf("problems with --adopt: %v", p.Problems)
		}
		m := members(p, "lab")
		if m["nas"].Action != Restart || !slices.Contains(m["nas"].Reasons, "replace a running interface that has no config from wglink") || m["pve1"].Action != Create {
			t.Errorf("plan with --adopt:\n%s", render(p))
		}
		l.apply(labNet, Options{Adopt: true})
		if !wgconf.IsManaged([]byte(l.conf("nas", "wg-lab"))) || !l.fakes["nas"].Up("wg-lab") {
			t.Errorf("not adopted: up %v, config:\n%s", l.fakes["nas"].Up("wg-lab"), l.conf("nas", "wg-lab"))
		}
		if log := l.fakes["nas"].Log(); !strings.Contains(log, "wg-quick down wg-lab\nsystemctl restart wg-quick@wg-lab.service\n") {
			t.Errorf("the running wg-lab wasn't replaced:\n%s", log)
		}
		if _, p := l.plan(labNet, Options{}); !p.Empty() || len(p.Problems) > 0 {
			t.Errorf("after adopting:\n%s", render(p))
		}
	})
	// wglink's own interface whose config was deleted looks the same, and
	// gets the same answer; one that is down is simply made again.
	t.Run("config deleted", func(t *testing.T) {
		l := newLab(t, "pve1", "nas")
		l.apply(labNet, Options{})
		os.Remove(filepath.Join(l.fakes["nas"].Dir, "wg-lab.conf"))
		os.Remove(filepath.Join(l.fakes["nas"].Stub, "log"))
		_, p := l.plan(labNet, Options{})
		if len(p.Problems) != 1 || !strings.Contains(p.Problems[0], "nas: wg-lab is running there") {
			t.Errorf("plan:\n%s", render(p))
		}
		l.fakes["nas"].SetDown("wg-lab")
		_, p = l.plan(labNet, Options{})
		if len(p.Problems) > 0 || members(p, "lab")["nas"].Action != Create {
			t.Errorf("plan with wg-lab down:\n%s", render(p))
		}
	})
}

// TestOtherLinkUnderIfaceName: "iface: eth0", where eth0 is the node's LAN
// link. Before, the plan showed a new interface; apply installed eth0.conf
// and enabled wg-quick@eth0 before wg-quick refused the link. The plan now
// has a problem that --adopt doesn't lift, whatever config is there.
func TestOtherLinkUnderIfaceName(t *testing.T) {
	const yaml = base + "  lab: {iface: eth0, members: [pve1, nas]}\n"
	left := string(wgconf.Render(wgconf.Interface{Network: "lab", Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/24")}, ListenPort: 51820}))
	for _, c := range []struct{ name, conf string }{
		{"no config", ""},
		{"a config of wglink's", left},
		{"another config", "[Interface]\nListenPort = 1\n"},
	} {
		for _, adopt := range []bool{false, true} {
			name := c.name
			if adopt {
				name += ", --adopt"
			}
			t.Run(name, func(t *testing.T) {
				l := newLab(t, "pve1", "nas")
				l.fakes["nas"].SetLink("eth0", "veth")
				if c.conf != "" {
					l.fakes["nas"].WriteFile("eth0.conf", c.conf)
				}
				refused(t, l, yaml, Options{Adopt: adopt}, "nas",
					"nas: eth0 is a network link there that isn't a WireGuard interface", "with or without --adopt", `"wglink net set lab --iface NAME"`)
				if !l.fakes["nas"].Up("eth0") {
					t.Error("eth0 is gone from nas")
				}
			})
		}
	}
}

// TestRenameAwayFromOtherLink is the path CF-02 reproduced: a write to
// "iface: tun0" failed at load and left wglink's tun0.conf behind, and once
// the name was corrected, the "interface renamed" removal deleted the tun0
// link. write.sh no longer leaves that config, but a node can still have
// one from an older wglink. The removal now deletes wglink's files and
// leaves the link, and the plan and apply's log say so.
func TestRenameAwayFromOtherLink(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	nas := l.fakes["nas"]
	nas.SetLink("tun0", "tun")
	nas.WriteFile("tun0.conf", string(wgconf.Render(wgconf.Interface{Network: "lab", Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/24")}, ListenPort: 51820})))
	nas.WriteFile("tun0.key", "priv00000000000000000000000000000000000009A=\n")

	_, p := l.plan(labNet, Options{})
	if len(p.Problems) > 0 || len(p.Removals) != 1 {
		t.Fatalf("plan:\n%s", render(p))
	}
	r := p.Removals[0]
	const reason = "interface renamed to wg-lab; only wglink's files go: the link tun0 there isn't a WireGuard interface and stays"
	if r.Node != "nas" || r.Iface != "tun0" || !r.Renamed || !r.KeepsLink || r.Reason != reason {
		t.Errorf("removal = %+v", r)
	}
	if !strings.Contains(render(p), "- nas tun0   "+reason+"\n") {
		t.Errorf("plan:\n%s", render(p))
	}

	log := l.apply(labNet, Options{})
	if !nas.Up("tun0") {
		t.Errorf("apply deleted tun0 on nas:\n%s", nas.Log())
	}
	if !slices.Contains(log, "nas: removed wglink's files for tun0; the link tun0 isn't a WireGuard interface, so it stays as it is") {
		t.Errorf("apply's log: %q", log)
	}
	for _, cmd := range []string{"wg-quick down tun0", "wg-quick@tun0.service"} {
		// The unit is disabled, but never stopped, restarted or started.
		for _, line := range strings.Split(nas.Log(), "\n") {
			if strings.Contains(line, cmd) && line != "systemctl disable --quiet wg-quick@tun0.service" {
				t.Errorf("apply ran %q on nas", line)
			}
		}
	}
	if got := files(t, nas); !slices.Equal(got, []string{"wg-lab.conf", "wg-lab.key"}) {
		t.Errorf("files on nas: %v", got)
	}
	if !nas.Up("wg-lab") {
		t.Error("wg-lab isn't up on nas")
	}
	if _, p := l.plan(labNet, Options{}); !p.Empty() || len(p.Problems) > 0 {
		t.Errorf("after the apply:\n%s", render(p))
	}
}

// TestLinkOfUnknownKind: a node whose wg can't list its interfaces can't
// say that a running wg-lab is WireGuard's, so the plan stops there, also
// for wglink's own interface and with --adopt.
func TestLinkOfUnknownKind(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	nas := l.fakes["nas"]
	nas.WriteStub("cant-list", "")
	os.Remove(filepath.Join(nas.Stub, "log"))
	changedNet := base + "  lab: {members: [pve1, nas], keepalive: 25}\n"
	for _, adopt := range []bool{false, true} {
		refused(t, l, changedNet, Options{Adopt: adopt}, "nas", "nas: couldn't tell whether wg-lab there is a WireGuard interface", `"wg show interfaces" failed`)
	}
	// A node without wg at all already has a problem that says what to
	// install; it gets no second one about the link.
	nas.Uninstall("wg", "wg-quick")
	_, p := l.plan(changedNet, Options{})
	if len(p.Problems) != 1 || !strings.Contains(p.Problems[0], "nas: wireguard-tools is not installed") {
		t.Errorf("problems without wg: %q", p.Problems)
	}
}
