package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// CF-29: the endpoint problems came in the order of a map, so one plan
// listed them differently from the next.
func TestEndpointProblemsInNameOrder(t *testing.T) {
	names := []string{"n1", "n2", "n3", "n4", "n5", "n6"}
	l := newLab(t, names...)
	yaml := "version: 1\nnodes:\n"
	for _, n := range names {
		yaml += "  " + n + ": {ssh: root@" + n + "}\n"
	}
	yaml += "networks:\n  lab: {members: [" + strings.Join(names, ", ") + "]}\n"
	var want []string
	for _, n := range names {
		want = append(want, n+`: endpoint: node `+n+`: set endpoint (or "none")`)
	}
	for range 10 {
		_, p := l.plan(yaml, Options{})
		got := slices.DeleteFunc(slices.Clone(p.Problems), func(s string) bool { return !strings.Contains(s, ": endpoint: ") })
		if !slices.Equal(got, want) {
			t.Fatalf("problems:\n%s", strings.Join(p.Problems, "\n"))
		}
	}
}

// cf29Running makes iface report port and an address in 10.99.0.0/24 on
// each of members, as it does while it runs, and applies yaml, which sets
// it up there. port is open on this machine (udpSocket), and so on every
// fake.
func cf29Running(t *testing.T, l *lab, yaml, iface string, port int, members ...string) {
	t.Helper()
	for i, name := range members {
		l.fakes[name].WriteStub("listen", fmt.Sprintf("%s\t%d\n", iface, port))
		l.fakes[name].WriteStub("addr", fmt.Sprintf("7: %s    inet 10.99.0.%d/24 scope global %s\n", iface, i+1, iface))
	}
	l.apply(yaml, Options{})
}

// TestALeftoverInterfaceStaysInUse: a network deleted from wglink.yaml
// keeps running on its nodes until a plan removes it. One that --net or
// --node leaves its removal out of counted as free all the same, since the
// state file records it, so another network was given its port or subnet
// and couldn't start beside it.
func TestALeftoverInterfaceStaysInUse(t *testing.T) {
	port := udpSocket(t)
	l := newLab(t, "pve1", "nas", "pi")
	cf29Running(t, l, fmt.Sprintf(base+"  old: {port: %d, members: [pve1, nas]}\n", port), "wg-old", port, "pve1", "nas")
	pinned := fmt.Sprintf(base+"  new: {port: %d, members: [pve1, nas]}\n", port)
	auto := base + "  new: {members: [pve1, nas]}\n"
	inUse := func(node string) string {
		return fmt.Sprintf("network new: port %d is already in use on %s", port, node)
	}

	// --net new leaves old's removal out: wg-old keeps its port and subnet.
	_, p := l.plan(pinned, Options{Networks: []string{"new"}})
	if !slices.Equal(p.Problems, []string{inUse("pve1")}) {
		t.Errorf("--net new, port pinned:\n%s", render(p))
	}
	_, p = l.plan(auto, Options{Networks: []string{"new"}})
	if len(p.Problems) > 0 || len(p.Networks) != 1 || p.Networks[0].Subnet.String() != "10.99.1.0/24" {
		t.Errorf("--net new:\n%s", render(p))
	}

	// --node pve1 removes wg-old there only; nas keeps it.
	_, p = l.plan(pinned, Options{Nodes: []string{"pve1"}})
	if !slices.Equal(p.Problems, []string{inUse("nas")}) {
		t.Errorf("--node pve1:\n%s", render(p))
	}

	// A plan that removes it everywhere frees what it holds, as before.
	_, p = l.plan(pinned, Options{})
	if len(p.Problems) > 0 || len(p.Removals) != 2 || p.Networks[0].Port != uint16(port) || p.Networks[0].Subnet.String() != "10.99.0.0/24" {
		t.Errorf("full plan:\n%s", render(p))
	}
}

// TestARenamedInterfaceIsItsNetworks: an interface renamed in wglink.yaml
// holds its network's own port and subnet under the old name until its
// removal runs, also when --node leaves that out. The network keeps them,
// and isn't in its own way.
func TestARenamedInterfaceIsItsNetworks(t *testing.T) {
	port := udpSocket(t)
	l := newLab(t, "pve1", "nas", "pi")
	lab := fmt.Sprintf(base+"  lab: {port: %d, members: [pve1, nas]}\n", port)
	cf29Running(t, l, lab, "wg-lab", port, "pve1", "nas")
	renamed := strings.Replace(lab, "lab: {", "lab: {iface: wg-lab2, ", 1)
	for _, opts := range []Options{{}, {Nodes: []string{"pve1"}}} {
		_, p := l.plan(renamed, opts)
		if len(p.Problems) > 0 || len(p.Networks) != 1 || p.Networks[0].Port != uint16(port) || p.Networks[0].Subnet.String() != "10.99.0.0/24" {
			t.Errorf("%+v:\n%s", opts, render(p))
		}
	}
}
