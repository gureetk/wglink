package engine

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// udpSocket opens a UDP socket of this process until the test ends and
// returns its port. It stands in for an interface's listen port: the fakes
// read this machine's /proc/net/udp. The port is kept away from the ones
// wglink picks by itself, which tests in other packages plan with at the
// same time, against the same /proc/net/udp.
func udpSocket(t *testing.T) int {
	t.Helper()
	for {
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if port := conn.LocalAddr().(*net.UDPAddr).Port; port < 51000 || port > 53000 {
			t.Cleanup(func() { conn.Close() })
			return port
		}
		conn.Close()
	}
}

// TestPortsWhenWgCantList is candidate B of the Ubuntu 26.04 notes. On a
// node where wg can't list its interfaces, as under Ubuntu 26.04's AppArmor
// profile where /run/wireguard exists, the probe reported no WireGuard
// ports at all. The plan then took the port of wglink's own interface,
// which is in /proc/net/udp, for someone else's, and every plan after the
// first apply stopped with "port 51820 is already in use on NODE (picked
// earlier; pin a different one with --port)". That named a clash that
// wasn't there, and its hint moved the network to another port on every
// member. Now the plan says what failed on the node, and reports no clash.
func TestPortsWhenWgCantList(t *testing.T) {
	port := udpSocket(t)
	yaml := fmt.Sprintf(base+"  lab: {port: %d, members: [pve1, nas]}\n", port)
	l := newLab(t, "pve1", "nas")
	for _, f := range l.fakes {
		f.WriteStub("listen", fmt.Sprintf("wg-lab\t%d\n", port))
	}
	l.apply(yaml, Options{})
	if _, p := l.plan(yaml, Options{}); !p.Empty() || len(p.Problems) > 0 || len(p.Warnings) > 0 {
		t.Fatalf("plan while wg lists its interfaces:\n%s", render(p))
	}
	inUse := func(msgs []string) bool {
		return slices.ContainsFunc(msgs, func(m string) bool { return strings.Contains(m, "already in use") })
	}
	failed := []string{"pve1: couldn't tell which UDP ports there belong to WireGuard interfaces", `"wg show all listen-port" failed`,
		"wglink can't tell which ports are free there", "check that command on pve1"}

	l.fakes["pve1"].WriteStub("cant-list", "")
	_, p := l.plan(yaml, Options{})
	if !said(p.Problems, failed...) || inUse(p.Problems) || said(p.Warnings, failed...) {
		t.Errorf("plan while wg can't list its interfaces on pve1:\n%s", render(p))
	}
	// The interface is up, so what #50 says about it is there as well.
	if !said(p.Problems, "pve1: couldn't tell whether wg-lab there is a WireGuard interface") || len(p.Problems) != 2 {
		t.Errorf("problems: %q", p.Problems)
	}
	clearLog(l, "pve1")
	refused(t, l, yaml, Options{}, "pve1", failed...)

	// For a node the plan doesn't change it is a warning, and the plan
	// goes on without that node's ports.
	_, p = l.plan(yaml, Options{Nodes: []string{"nas"}})
	if len(p.Problems) > 0 || !said(p.Warnings, failed...) || !p.Empty() {
		t.Errorf("plan --node nas:\n%s", render(p))
	}

	// With the interface down nothing of wglink's holds a port, and the
	// plan still says that it can't tell.
	l.fakes["pve1"].SetDown("wg-lab")
	_, p = l.plan(yaml, Options{})
	if !said(p.Problems, failed...) || inUse(p.Problems) || len(p.Problems) != 1 {
		t.Errorf("plan with wg-lab down on pve1:\n%s", render(p))
	}

	// Once wg lists its interfaces again, so does the plan.
	os.Remove(filepath.Join(l.fakes["pve1"].Stub, "cant-list"))
	_, p = l.plan(yaml, Options{})
	if len(p.Problems) > 0 || said(p.Warnings, failed...) || inUse(p.Problems) {
		t.Errorf("plan once wg lists its interfaces again:\n%s", render(p))
	}

	// A port that isn't wglink's still counts where wg can say so.
	l.fakes["nas"].WriteStub("listen", "")
	_, p = l.plan(yaml, Options{})
	if !said(p.Problems, fmt.Sprintf("port %d is already in use on nas", port)) {
		t.Errorf("plan with the port held by something else on nas:\n%s", render(p))
	}
}

// TestPortsWithoutWg: without wg on a node nothing lists WireGuard's ports
// either. The plan says what to install, as before, and no longer names a
// port clash next to it.
func TestPortsWithoutWg(t *testing.T) {
	port := udpSocket(t)
	yaml := fmt.Sprintf(base+"  lab: {port: %d, members: [pve1, nas]}\n", port)
	l := newLab(t, "pve1", "nas")
	for _, f := range l.fakes {
		f.WriteStub("listen", fmt.Sprintf("wg-lab\t%d\n", port))
	}
	l.apply(yaml, Options{})
	l.fakes["pve1"].Uninstall("wg")
	_, p := l.plan(yaml, Options{})
	if !said(p.Problems, "pve1: wireguard-tools is not installed") || said(p.Problems, "already in use") || said(p.Problems, "wg show all listen-port") {
		t.Errorf("plan without wg on pve1:\n%s", render(p))
	}
}

// TestAnotherNetworksPortWhenWgSaysZero (owner note D of the Stage 3
// sign-off): wireguard-go on a host without IPv6 reports listen port 0.
// For an interface the probe is asked about, the plan takes the port from
// its config; for one of another network of this inventory, which an
// "apply --net" leaves out, it had nothing, and the interface's own
// socket made its network's port "already in use" on the node, with the
// advice to pin a different one. The probe now reports each WireGuard
// interface's port from its config where wg says 0.
func TestAnotherNetworksPortWhenWgSaysZero(t *testing.T) {
	lab, web := udpSocket(t), udpSocket(t)
	yaml := fmt.Sprintf(base+"  lab: {port: %d, members: [pve1, nas]}\n  web: {port: %d, members: [pve1, nas]}\n", lab, web)
	l := newLab(t, "pve1", "nas")
	// The sockets stand for the interfaces' own, which wg reports.
	for _, f := range l.fakes {
		f.WriteStub("listen", fmt.Sprintf("wg-lab\t%d\nwg-web\t%d\n", lab, web))
	}
	l.apply(yaml, Options{})
	for _, f := range l.fakes {
		f.WriteStub("listen", "wg-lab\t0\nwg-web\t0\n")
	}
	for _, opts := range []Options{{}, {Networks: []string{"lab"}}, {Networks: []string{"web"}}, {Nodes: []string{"nas"}}} {
		_, p := l.plan(yaml, opts)
		for _, msg := range slices.Concat(p.Problems, p.Warnings) {
			if strings.Contains(msg, "already in use") {
				t.Errorf("plan %+v: %s", opts, msg)
			}
		}
		if !p.Empty() {
			t.Errorf("plan %+v:\n%s", opts, render(p))
		}
	}
}
