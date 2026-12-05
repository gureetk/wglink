package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/runner"
)

// CF-13: one network whose addresses can't be worked out stopped the plan
// of every network, and with it removals and the checks of nodes. Each
// network is resolved on its own now.

const (
	// home, lab and web get 10.99.0.0/24, 10.99.1.0/24 and 10.99.2.0/24,
	// and ports 51820 to 51822.
	cf13First = base + `  home: {members: [pve1, pi]}
  lab: {members: [pve1, nas]}
  web: {members: [pve1, nas, pi]}
`
	// home and web change, nas leaves web, and new is added on nas and pi.
	cf13Then = base + `  home: {members: [pve1, pi], keepalive: 25}
  lab: {members: [pve1, nas]}
  new: {members: [nas, pi]}
  web: {members: [pve1, pi], keepalive: 25}
`
	labBroken = "network lab: subnet 10.99.1.0/24 overlaps 10.99.1.0/24 (address on eth1) on pve1 (picked earlier; pin a different one with --subnet)"
)

// cf13Lab applies cf13First, then gives pve1 an address in lab's subnet,
// as when it joins a LAN that happens to use it.
func cf13Lab(t *testing.T) *lab {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(cf13First, Options{})
	l.fakes["pve1"].WriteStub("addr", "4: eth1    inet 10.99.1.50/24 brd 10.99.1.255 scope global eth1\n")
	return l
}

func planned(p *Plan) []string {
	var out []string
	for _, n := range p.Networks {
		out = append(out, n.Name)
	}
	return out
}

func TestOneBrokenNetworkBesideHealthyOnes(t *testing.T) {
	l := cf13Lab(t)
	// pi is reached over SSH and has no systemd, which checkRevert warns
	// about; nas doesn't run wglink as root, which checkNodes finds.
	l.sshLike(func(name string) runner.Runner { return l.fakes[name].Runner() }, "pi")
	l.fakes["nas"].WriteStub("uid", "1000")
	_, p := l.plan(cf13Then, Options{})

	if got := planned(p); !slices.Equal(got, []string{"home", "new", "web"}) {
		t.Fatalf("planned %v:\n%s", got, render(p))
	}
	wantProblems := []string{labBroken, "nas: wglink needs root there; connect as root or set sudo: true"}
	if !slices.Equal(p.Problems, wantProblems) {
		t.Errorf("problems:\n%q\nwant:\n%q", p.Problems, wantProblems)
	}
	if m := members(p, "home"); m["pve1"].Action != Live || m["pi"].Action != Live {
		t.Errorf("home:\n%s", render(p))
	}
	if len(p.Removals) != 1 || p.Removals[0].Node != "nas" || p.Removals[0].Iface != "wg-web" {
		t.Errorf("removals:\n%s", render(p))
	}
	if !slices.Contains(p.Warnings, "pi has no systemd, so if a change cuts wglink off from it, it can't undo the change by itself") {
		t.Errorf("warnings: %q", p.Warnings)
	}
	// new keeps clear of lab's subnet and port: lab gets them back once
	// pve1's address is out of the way.
	if n := p.Networks[1]; n.Subnet.String() != "10.99.3.0/24" || n.Port != 51823 {
		t.Errorf("new got %s udp/%d:\n%s", n.Subnet, n.Port, render(p))
	}
	if s, p := l.plan(cf13Then, Options{}); s.Apply(ctx, p, func(string, ...any) {}) == nil {
		t.Error("apply went ahead with a problem")
	}
}

func TestNetScopesABrokenNetwork(t *testing.T) {
	l := cf13Lab(t)

	// Outside --net, lab's trouble is a warning, and home applies.
	_, p := l.plan(cf13Then, Options{Networks: []string{"home"}})
	if len(p.Problems) > 0 || !slices.Contains(p.Warnings, labBroken) || !slices.Equal(planned(p), []string{"home"}) {
		t.Fatalf("--net home:\n%s", render(p))
	}
	log := strings.Join(l.apply(cf13Then, Options{Networks: []string{"home"}}), "\n")
	if !strings.Contains(log, "pve1: updated live wg-home") || !strings.Contains(l.conf("pi", "wg-home"), "PersistentKeepalive = 25") {
		t.Errorf("apply --net home:\n%s", log)
	}
	if st := l.loadState(); st.Networks["lab"].Subnet.String() != "10.99.1.0/24" {
		t.Errorf("lab's record changed: %+v", st.Networks["lab"])
	}

	// With --net lab, it is a problem, and nothing is planned.
	_, p = l.plan(cf13Then, Options{Networks: []string{"lab"}})
	if !slices.Equal(p.Problems, []string{labBroken}) || len(p.Networks) > 0 {
		t.Errorf("--net lab:\n%s", render(p))
	}

	// Once pve1's address is gone, lab plans with the subnet it had.
	l.fakes["pve1"].WriteStub("addr", "")
	_, p = l.plan(cf13Then, Options{})
	if len(p.Problems) > 0 || !slices.Equal(planned(p), []string{"home", "lab", "new", "web"}) || p.Networks[1].Subnet.String() != "10.99.1.0/24" {
		t.Errorf("after the fix:\n%s", render(p))
	}
}

// TestABrokenNetworkFromTheInventoryAlone: an error that needs no node,
// such as a pinned subnet too small for its members, stopped every
// network's plan too, also with --net leaving it out.
func TestABrokenNetworkFromTheInventoryAlone(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(cf13First, Options{})
	pinned := strings.Replace(cf13Then, "  lab: {members: [pve1, nas]}\n", "  lab: {subnet: 10.50.0.0/30, members: {pve1: auto, nas: auto, pi: auto}}\n", 1)
	_, p := l.plan(pinned, Options{Networks: []string{"home"}})
	if len(p.Problems) > 0 || !slices.Equal(planned(p), []string{"home"}) || !slices.ContainsFunc(p.Warnings, func(w string) bool { return strings.HasPrefix(w, "network lab: subnet 10.50.0.0/30 is full") }) {
		t.Errorf("--net home:\n%s", render(p))
	}
	_, p = l.plan(pinned, Options{})
	if !slices.Equal(planned(p), []string{"home", "new", "web"}) || len(p.Problems) != 1 || !strings.HasPrefix(p.Problems[0], "network lab: subnet 10.50.0.0/30 is full") {
		t.Errorf("plan:\n%s", render(p))
	}
}

// TestExportBesideABrokenNetwork: export plans only its own network, and
// another network's trouble, here a pinned subnet too small for its
// members, kept it from working out addresses.
func TestExportBesideABrokenNetwork(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	inv := strings.Replace(cf13First, "networks:\n", "  phone: {manual: {pubkey: '"+phoneKey+"'}, endpoint: none}\nnetworks:\n", 1) +
		"  road: {members: [nas, phone]}\n"
	l.apply(inv, Options{})
	broken := strings.Replace(inv, "  lab: {members: [pve1, nas]}\n", "  lab: {subnet: 10.50.0.0/30, members: {pve1: auto, nas: auto, pi: auto}}\n", 1)
	ex, err := l.session(broken).Export(ctx, "road", "phone", taken)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if !strings.Contains(string(ex.Config), "Address = 10.99.2.2/24") {
		t.Errorf("config:\n%s", ex.Config)
	}
	if !slices.ContainsFunc(ex.Plan.Warnings, func(w string) bool { return strings.HasPrefix(w, "network lab: subnet 10.50.0.0/30 is full") }) {
		t.Errorf("warnings: %q", ex.Plan.Warnings)
	}
	// The broken network itself still can't be exported.
	withPhone := strings.Replace(broken, "nas: auto, pi: auto}", "nas: auto, pi: auto, phone: auto}", 1)
	if _, err := l.session(withPhone).Export(ctx, "lab", "phone", taken); err == nil || err.Error() != "can't work out addresses for lab" {
		t.Errorf("export from lab: %v", err)
	}
}
