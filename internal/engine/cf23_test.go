package engine

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/state"
	"github.com/gureetk/wglink/internal/wgconf"
)

// TestHandEditedHubConfig (CF-23): a line wglink doesn't write is added by
// hand to the hub's [Interface]. wg-quick ran or read it at the last start,
// and a live load leaves that as it is. Before, plan wrote the file back
// and loaded it live ("undo edits made on the node"); now it restarts the
// interface.
func TestHandEditedHubConfig(t *testing.T) {
	for _, line := range []string{
		"PostUp = iptables -A FORWARD -i %i -j ACCEPT",
		"Table = off",
		"DNS = 10.99.0.53",
		"PostUp = " + wgconf.Forward6Hook,
	} {
		t.Run(line, func(t *testing.T) {
			l := newLab(t, "pve1", "nas", "pi")
			l.apply(hubNet, Options{})
			conf := l.conf("pve1", "wg-lab")
			l.editConf("pve1", wgconf.HubLine+"\n", wgconf.HubLine+"\n"+line+"\n")
			_, p := l.plan(hubNet, Options{})
			m := members(p, "lab")
			want := []string{"edited on the node since the last apply", "settings in [Interface] that wglink doesn't write"}
			if m["pve1"].Action != Restart || !slices.Equal(m["pve1"].Reasons, want) || m["nas"].Action != Keep || m["pi"].Action != Keep {
				t.Fatalf("plan:\n%s", render(p))
			}
			if strings.Contains(render(p), strings.SplitN(line, " = ", 2)[1]) {
				t.Errorf("the plan shows the line:\n%s", render(p))
			}
			f := l.fakes["pve1"]
			before := f.Log()
			l.apply(hubNet, Options{})
			if log := strings.TrimPrefix(f.Log(), before); !strings.Contains(log, "systemctl restart wg-quick@wg-lab.service") || strings.Contains(log, "wg syncconf") {
				t.Errorf("not restarted:\n%s", log)
			}
			if got := l.conf("pve1", "wg-lab"); got != conf || f.Forwarding("wg-lab", "ipv4") != "1" {
				t.Errorf("config:\n%s\nforwarding %q", got, f.Forwarding("wg-lab", "ipv4"))
			}
			if _, p := l.plan(hubNet, Options{}); !p.Empty() {
				t.Errorf("plan after:\n%s", render(p))
			}
		})
	}
}

// A line added to a [Peer] section is undone live, as before: wg syncconf
// sets peers whole.
func TestHandEditedPeerSection(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(hubNet, Options{})
	l.editConf("pve1", "# nas\n", "# nas\n# a note\n")
	_, p := l.plan(hubNet, Options{})
	if m := members(p, "lab")["pve1"]; m.Action != Live || !slices.Equal(m.Reasons, []string{"edited on the node since the last apply", "undo edits made on the node"}) {
		t.Errorf("plan:\n%s", render(p))
	}
}

// A hub that wglink 0.4 set up, whose IPv6 forwarding hook was deleted by
// hand: moving it to the hub line stays live, and the node turns IPv6
// forwarding on itself, as it does for every hub. The plan says that IPv6
// forwarding is off there (F-01).
func TestOlderHubWithoutItsIPv6Hook(t *testing.T) {
	const hub6 = base + "  lab: {members: [pve1, nas, pi], hub: pve1, ipv6: fd00:99::/64}\n"
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(hub6, Options{})
	f := l.fakes["pve1"]
	conf := l.conf("pve1", "wg-lab")
	// What wglink 0.4 wrote, less the IPv6 hook, with forwarding off.
	old := strings.Replace(conf, wgconf.HubLine+"\n", "PostUp = "+wgconf.ForwardHook+"\n", 1)
	os.WriteFile(filepath.Join(f.Dir, "wg-lab.conf"), []byte(old), 0o600)
	os.RemoveAll(filepath.Join(f.Units, "wg-quick@wg-lab.service.d"))
	os.WriteFile(filepath.Join(f.Sysctl, "net", "ipv6", "conf", "wg-lab", "force_forwarding"), []byte("0\n"), 0o644)
	st, _ := state.Load(l.dir)
	st.Networks["lab"].Members["pve1"].Applied = wgconf.Hash([]byte(old))
	st.Save(l.dir)

	_, p := l.plan(hub6, Options{})
	if m := members(p, "lab")["pve1"]; m.Action != Live || m.forwardOnly || !slices.Equal(m.Reasons, []string{"forwarding set outside wg-quick", "IPv6 forwarding is off, turn it on"}) {
		t.Fatalf("plan:\n%s", render(p))
	}
	l.apply(hub6, Options{})
	if l.conf("pve1", "wg-lab") != conf || f.Forwarding("wg-lab", "ipv6") != "1" {
		t.Errorf("forwarding %q, config:\n%s", f.Forwarding("wg-lab", "ipv6"), l.conf("pve1", "wg-lab"))
	}
}
