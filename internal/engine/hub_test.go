package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/state"
	"github.com/gureetk/wglink/internal/wgconf"
)

const hubNet = base + "  lab: {members: [pve1, nas, pi], hub: pve1}\n"

func TestHubNetwork(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(hubNet, Options{})

	hub := l.conf("pve1", "wg-lab")
	for _, want := range []string{
		"\n" + wgconf.HubLine + "\n",
		"# nas\nPublicKey = pub0000000000000000000000000000000000000201=\nAllowedIPs = 10.99.0.2/32\n",
		"# pi\nPublicKey = pub0000000000000000000000000000000000000301=\nAllowedIPs = 10.99.0.3/32\n",
	} {
		if !strings.Contains(hub, want) {
			t.Errorf("hub config lacks %q:\n%s", want, hub)
		}
	}
	// The node turns forwarding on, and under systemd so does a drop-in.
	if f := l.fakes["pve1"]; f.Forwarding("wg-lab", "ipv4") != "1" || !strings.Contains(f.DropIn("wg-lab"), "ExecStartPost=") || strings.Contains(hub, "PostUp") {
		t.Errorf("pve1: forwarding %q, drop-in:\n%s", f.Forwarding("wg-lab", "ipv4"), f.DropIn("wg-lab"))
	}
	spoke := l.conf("nas", "wg-lab")
	if l.fakes["nas"].Forwarding("wg-lab", "ipv4") != "0" || l.fakes["nas"].DropIn("wg-lab") != "" {
		t.Errorf("nas forwards")
	}
	if strings.Contains(spoke, "PostUp") || strings.Contains(spoke, wgconf.HubLine) || strings.Contains(spoke, "# pi") || !strings.Contains(spoke, "# pve1\nPublicKey = pub0000000000000000000000000000000000000101=\nAllowedIPs = 10.99.0.0/24\n") {
		t.Errorf("spoke config:\n%s", spoke)
	}

	// Status only has links to the hub.
	r := l.status(hubNet, StatusOptions{NoPing: true})
	var pairs []string
	for _, k := range r.Networks[0].Links {
		pairs = append(pairs, k.A+"-"+k.B)
	}
	if strings.Join(pairs, " ") != "pve1-nas pve1-pi" {
		t.Errorf("links = %v", pairs)
	}

	// Back to a full mesh: spokes change live, the hub restarts without forwarding.
	mesh := base + "  lab: {members: [pve1, nas, pi]}\n"
	_, p := l.plan(mesh, Options{})
	m := members(p, "lab")
	if m["pve1"].Action != Restart || !strings.Contains(strings.Join(m["pve1"].Reasons, ","), "forwarding off") || m["nas"].Action != Live {
		t.Errorf("plan:\n%s", render(p))
	}
	l.apply(mesh, Options{})
	if c := l.conf("nas", "wg-lab"); !strings.Contains(c, "# pi\n") || !strings.Contains(c, "AllowedIPs = 10.99.0.1/32") {
		t.Errorf("nas after going back to a mesh:\n%s", c)
	}
	if f := l.fakes["pve1"]; f.Forwarding("wg-lab", "ipv4") != "0" || f.DropIn("wg-lab") != "" || strings.Contains(l.conf("pve1", "wg-lab"), wgconf.HubLine) {
		t.Errorf("pve1 still forwards: %q\n%s", f.Forwarding("wg-lab", "ipv4"), f.DropIn("wg-lab"))
	}
}

// TestHubFromOlderWglink moves a hub that wglink 0.4 set up, whose config
// turns forwarding on in wg-quick PostUp hooks, to a hub line and the
// node's own forwarding, live. On Ubuntu 26.04 such a hub can't start again.
func TestHubFromOlderWglink(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(hubNet, Options{})
	// Make pve1's config, state and drop-in what wglink 0.4 left.
	f := l.fakes["pve1"]
	path := filepath.Join(f.Dir, "wg-lab.conf")
	conf := l.conf("pve1", "wg-lab")
	old := strings.Replace(conf, wgconf.HubLine+"\n", "PostUp = "+wgconf.ForwardHook+"\n", 1)
	if old == conf {
		t.Fatalf("no hub line:\n%s", conf)
	}
	os.WriteFile(path, []byte(old), 0o600)
	os.RemoveAll(filepath.Join(f.Units, "wg-quick@wg-lab.service.d"))
	st, _ := state.Load(l.dir)
	st.Networks["lab"].Members["pve1"].Applied = wgconf.Hash([]byte(old))
	st.Save(l.dir)

	_, p := l.plan(hubNet, Options{})
	m := members(p, "lab")
	if pve1 := m["pve1"]; pve1.Action != Live || pve1.Drift || strings.Join(pve1.Reasons, ",") != "forwarding set outside wg-quick" || m["nas"].Action != Keep || m["pi"].Action != Keep {
		t.Errorf("plan:\n%s", render(p))
	}
	if out := render(p); !strings.Contains(out, "~ pve1  10.99.0.1       forwarding set outside wg-quick (live)") {
		t.Errorf("plan:\n%s", out)
	}
	before := f.Log()
	l.apply(hubNet, Options{})
	if log := strings.TrimPrefix(f.Log(), before); !strings.Contains(log, "wg syncconf wg-lab") || strings.Contains(log, "restart") {
		t.Errorf("not loaded live:\n%s", log)
	}
	if got := l.conf("pve1", "wg-lab"); got != conf {
		t.Errorf("config:\n%s\nwant:\n%s", got, conf)
	}
	if f.Forwarding("wg-lab", "ipv4") != "1" || f.DropIn("wg-lab") == "" {
		t.Errorf("forwarding %q, drop-in:\n%s", f.Forwarding("wg-lab", "ipv4"), f.DropIn("wg-lab"))
	}
	if _, p := l.plan(hubNet, Options{}); !p.Empty() {
		t.Errorf("plan after moving:\n%s", render(p))
	}
}

func TestHubMustBeAMember(t *testing.T) {
	_, err := newLab(t, "pve1").sessionErr(base + "  lab: {members: [pve1, nas], hub: pi}\n")
	if err == nil || !strings.Contains(err.Error(), "hub: pi isn't a member") {
		t.Errorf("err = %v", err)
	}
}
