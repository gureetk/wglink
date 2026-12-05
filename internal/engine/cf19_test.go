package engine

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/state"
)

// CF-19: the random IPv6 subnet was a hash of the controller's hostname,
// the inventory's directory and the network's name, so that plan and apply
// picked the same one. It is drawn from the OS random source now, and the
// plan shows it as not chosen yet.

const v6Lab = base + "  lab: {ipv6: auto, members: [pve1, nas, pi]}\n"

// TestIPv6SubnetPerInventory: two inventories at the same path on
// machines with the same hostname, as two controllers set up from one
// image, drew the same subnet for networks of the same name.
func TestIPv6SubnetPerInventory(t *testing.T) {
	first := newLab(t, "pve1", "nas", "pi")
	first.apply(v6Lab, Options{})
	a := first.loadState().Networks["lab"].Subnet6

	// The second controller: other nodes, its own state file, the same
	// directory, and this test's hostname for both.
	second := newLab(t, "pve1", "nas", "pi")
	second.dir = first.dir
	if err := os.Remove(filepath.Join(second.dir, state.FileName)); err != nil {
		t.Fatal(err)
	}
	second.apply(v6Lab, Options{})
	b := second.loadState().Networks["lab"].Subnet6
	if !a.IsValid() || !b.IsValid() || a == b {
		t.Errorf("both inventories have %s and %s", a, b)
	}
}

// TestPlanShowsIPv6NotChosenYet: a plan draws a subnet for the configs it
// renders, and the apply of that plan records it; another plan would draw
// another, so the plan doesn't show it.
func TestPlanShowsIPv6NotChosenYet(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	_, p1 := l.plan(v6Lab, Options{})
	s, p := l.plan(v6Lab, Options{})
	np := p.Networks[0]
	out := render(p)
	if !np.New6 || !strings.Contains(out, "network lab   wg-lab   10.99.0.0/24, IPv6 not chosen yet   udp/51820\n") || strings.Contains(out, "fd") || out != render(p1) {
		t.Fatalf("plan:\n%s", out)
	}
	if np.Subnet6 == p1.Networks[0].Subnet6 {
		t.Errorf("two plans drew %s", np.Subnet6)
	}

	var log []string
	if err := s.Apply(ctx, p, func(f string, a ...any) { log = append(log, fmt.Sprintf(f, a...)) }); err != nil {
		t.Fatal(err)
	}
	sub := l.loadState().Networks["lab"].Subnet6
	if sub != np.Subnet6 || !slices.Contains(log, "network lab: picked IPv6 subnet "+sub.String()+" at random") {
		t.Errorf("planned %s, recorded %s, log:\n%s", np.Subnet6, sub, strings.Join(log, "\n"))
	}
	if c := l.conf("nas", "wg-lab"); !strings.Contains(c, "Address = 10.99.0.2/24, "+host6(sub, 2).String()+"/64\n") {
		t.Errorf("nas:\n%s", c)
	}

	// From then on it is the recorded one, shown as such.
	_, p = l.plan(v6Lab, Options{})
	if out := render(p); p.Networks[0].New6 || !p.Empty() || !strings.Contains(out, "10.99.0.0/24, "+sub.String()+"   udp/51820") {
		t.Errorf("plan after apply:\n%s", out)
	}
	if log := l.apply(v6Lab, Options{}); slices.ContainsFunc(log, func(s string) bool { return strings.Contains(s, "picked") }) {
		t.Errorf("picked again: %q", log)
	}

	// A pinned subnet is shown before the first apply too.
	pinned := v6Lab + "  web: {ipv6: fd12:3456:789a::/64, members: [pve1, nas]}\n"
	_, p = l.plan(pinned, Options{})
	if out := render(p); p.Networks[1].New6 || !strings.Contains(out, "network web   wg-web   10.99.1.0/24, fd12:3456:789a::/64   udp/51821\n") {
		t.Errorf("pinned:\n%s", out)
	}
}

// TestTurningIPv6On: members of a network that gets IPv6 restart, and the
// plan says so without the addresses it drew.
func TestTurningIPv6On(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	v4 := strings.Replace(v6Lab, "ipv6: auto, ", "", 1)
	l.apply(v4, Options{})
	both := strings.Replace(v6Lab, "ipv6: auto,", "ipv6: auto, keepalive: 25,", 1)
	_, p := l.plan(both, Options{})
	out := render(p)
	if strings.Contains(out, "fd") || !strings.Contains(out, "10.99.0.0/24, IPv6 not chosen yet") {
		t.Errorf("plan:\n%s", out)
	}
	for name, m := range members(p, "lab") {
		want := []string{"peer nas: keepalive 0 -> 25", "peer pi: keepalive 0 -> 25", "peer pve1: keepalive 0 -> 25", new6Reason}
		want = slices.DeleteFunc(want, func(r string) bool { return r == "peer "+name+": keepalive 0 -> 25" })
		if m.Action != Restart || !slices.Equal(m.Reasons, want) {
			t.Errorf("%s: %v %q", name, m.Action, m.Reasons)
		}
	}
	l.apply(both, Options{})
	sub := l.loadState().Networks["lab"].Subnet6
	if c := l.conf("pi", "wg-lab"); !sub.IsValid() || !strings.Contains(c, "Address = 10.99.0.3/24, "+host6(sub, 3).String()+"/64\n") || !strings.Contains(c, "AllowedIPs = 10.99.0.1/32, "+host6(sub, 1).String()+"/128\n") {
		t.Errorf("pi with %s:\n%s", sub, c)
	}
	if _, p := l.plan(both, Options{}); !p.Empty() {
		t.Errorf("plan after:\n%s", render(p))
	}
}

// TestExportRecordsTheIPv6SubnetItGave: an export before any apply draws
// the subnet, puts it in the config it gives, and records it, as apply does.
func TestExportRecordsTheIPv6SubnetItGave(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	inv := strings.Replace(base, "networks:\n", "  phone: {manual: {pubkey: '"+phoneKey+"'}, endpoint: none}\nnetworks:\n", 1) +
		"  road: {ipv6: auto, members: [nas, phone]}\n"
	ex, err := l.session(inv).Export(ctx, "road", "phone", taken)
	if err != nil {
		t.Fatal(err)
	}
	sub := l.loadState().Networks["road"].Subnet6
	if !sub.IsValid() || !strings.Contains(string(ex.Config), "Address = 10.99.0.2/24, "+host6(sub, 2).String()+"/64\n") {
		t.Fatalf("recorded %s, exported:\n%s", sub, ex.Config)
	}
	l.apply(inv, Options{})
	if c := l.conf("nas", "wg-road"); !strings.Contains(c, "Address = 10.99.0.1/24, "+host6(sub, 1).String()+"/64\n") {
		t.Errorf("nas with %s:\n%s", sub, c)
	}
}

// host6 is the address with host number n in subnet.
func host6(subnet netip.Prefix, n byte) netip.Addr {
	b := subnet.Addr().As16()
	b[15] = n
	return netip.AddrFrom16(b)
}
