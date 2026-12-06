//go:build integration

package integration

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/wgconf"
)

// capture is a runner that keeps everything a node sends back.
type capture struct {
	runner.Runner
	out *bytes.Buffer
}

func (c capture) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	out, err := c.Runner.Run(ctx, argv, stdin)
	c.out.Write(out)
	return out, err
}

// TestStatusOfAll: a WireGuard link renamed to "all" (Stage 0.2, item 1).
// Linux refuses to create a link of that name, but renames one that has no
// IPv6 state to it. wg show reads "all" as every interface, so status.sh's
// "wg show all dump" put each field one place to the right, past the mask:
// the link's private key and its preshared key reached wglink, and
// "status --local --json" printed the preshared key. status.sh doesn't ask
// wg about "all" now.
func TestStatusOfAll(t *testing.T) {
	l := newLab(t)
	nd := l.netnsNode("allnode", 1)
	// A link with a key and a peer with a preshared key, both in files the
	// leak check reads. An MTU below 1280 keeps IPv6 off the link, which
	// the rename needs where IPv6 is on.
	l.mustOn("allnode", "sh", "-c", `set -e
cd /etc/wireguard
wg genkey >test-all.key
wg genpsk >test-all.psk.peer
if [ -d /sys/module/wireguard ]; then
	ip link add wgk mtu 1200 type wireguard
else
	wireguard-go wgk
	ip link set dev wgk mtu 1200
fi
wg set wgk private-key /etc/wireguard/test-all.key listen-port 51960 \
	peer "$(wg genkey | wg pubkey)" preshared-key /etc/wireguard/test-all.psk.peer \
	allowed-ips 198.18.60.2/32 endpoint 192.0.2.7:51820
ip link set dev wgk name all
ip link set dev all up`)
	secrets := map[string]string{
		"private key":   strings.TrimSpace(l.nodeFile("allnode", "test-all.key")),
		"preshared key": strings.TrimSpace(l.nodeFile("allnode", "test-all.psk.peer")),
	}

	// Status asked about "all" by name, as for a network with iface: all:
	// nothing secret may leave the node, whatever wglink does with it.
	var sent bytes.Buffer
	n := node.Node{Runner: capture{runner.Exec{Prefix: nd.run}, &sent}, Service: "none"}
	st, err := n.Status(context.Background(), []string{"all"}, nil)
	for what, s := range secrets {
		if strings.Contains(sent.String(), s) {
			t.Errorf("the %s of all left the node", what)
		}
	}
	if err != nil {
		t.Fatalf("status of all: %v", err)
	}
	// With the kernel module, wg lists "all". wireguard-go names its
	// socket after the name it started with (wgk), so wg doesn't list
	// "all", and status takes it for a link that isn't WireGuard (CF-10).
	listed := slices.Contains(strings.Fields(l.mustOn("allnode", "wg", "show", "interfaces")), "all")
	if a := st.Ifaces["all"]; a == nil || a.Up != listed || a.Other == listed || a.PublicKey != "" || len(a.Peers) > 0 {
		t.Errorf("status of all, which wg lists: %v: %s", listed, hideKeys(fmt.Sprintf("%+v", a)))
	}

	// status --local on the node, which asks wg for every interface: with
	// the kernel module that list has "all" in it. The lab's leak check
	// reads what it prints.
	out := l.mustOn("allnode", bin, "status", "--local", "--json", "--no-ping")
	for what, s := range secrets {
		if strings.Contains(out, s) {
			t.Errorf("status --local printed the %s of all", what)
		}
	}
}

// TestRemoveOldUnitName removes, under this machine's real systemd, an
// interface wglink wrote before it refused such names, "wgl9.service",
// while the admin's own wg-quick@wgl9 runs. systemd reads
// "wg-quick@wgl9.service" as wgl9's unit, so removing used to stop and
// disable the admin's tunnel (Stage 0.2, item 2). wglink names the unit in
// full now, wg-quick@wgl9.service.service, whose instance is the whole
// name (Stage 1 decision 5a).
func TestRemoveOldUnitName(t *testing.T) {
	if os.Getenv("WGLINK_INTEGRATION_HOST") != "1" {
		t.Skip("set WGLINK_INTEGRATION_HOST=1 to run: it adds a wg-quick unit to this machine")
	}
	const admin, old = "wgl9", "wgl9.service"
	root := func(argv ...string) (string, error) {
		argv = append(sudo(), argv...)
		out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	mustRoot := func(argv ...string) string {
		t.Helper()
		out, err := root(argv...)
		if err != nil {
			t.Fatalf("%s: %v\n%s", strings.Join(argv, " "), err, out)
		}
		return out
	}
	cleanup := func() {
		root("systemctl", "disable", "--now", "wg-quick@"+admin+".service")
		root("systemctl", "reset-failed", "wg-quick@"+admin+".service")
		root("ip", "link", "del", "dev", old)
		root("rm", "-f", "/etc/wireguard/"+admin+".conf", "/etc/wireguard/"+old+".conf", "/etc/wireguard/"+old+".key")
	}
	cleanup()
	t.Cleanup(cleanup)

	// The admin's own tunnel, started by systemd.
	mustRoot("sh", "-c", `umask 077; printf '[Interface]\nPrivateKey = %s\nAddress = 198.18.9.1/24\nListenPort = 51997\n' "$(wg genkey)" >"$1"`, "sh", "/etc/wireguard/"+admin+".conf")
	mustRoot("systemctl", "enable", "--now", "wg-quick@"+admin)
	adminIndex := mustRoot("cat", "/sys/class/net/"+admin+"/ifindex")

	// What an older wglink left for "wgl9.service": its config, its key and
	// its link.
	conf := wgconf.Render(wgconf.Interface{Network: "old", Addresses: []netip.Prefix{netip.MustParsePrefix("198.18.10.1/24")}, ListenPort: 51998})
	mustRoot("sh", "-c", `umask 077; printf '%s' "$2" >"$1"`, "sh", "/etc/wireguard/"+old+".conf", string(conf))
	mustRoot("sh", "-c", `umask 077; wg genkey >"$1"`, "sh", "/etc/wireguard/"+old+".key")
	mustRoot("ip", "link", "add", "dev", old, "type", "wireguard")

	host := node.Node{Runner: runner.Local{Sudo: true}, Service: "systemd"}
	if kept, err := host.Remove(context.Background(), old); err != nil || kept {
		t.Fatalf("removing %s: kept the link %v, %v", old, kept, err)
	}

	if out, _ := root("systemctl", "is-active", "wg-quick@"+admin); out != "active" {
		t.Errorf("wg-quick@%s is %s after removing %s", admin, out, old)
	}
	if out, _ := root("systemctl", "is-enabled", "wg-quick@"+admin); out != "enabled" {
		t.Errorf("wg-quick@%s is %s after removing %s", admin, out, old)
	}
	if out, _ := root("cat", "/sys/class/net/"+admin+"/ifindex"); out != adminIndex {
		t.Errorf("%s was recreated or removed: ifindex %s, was %s", admin, out, adminIndex)
	}
	if _, err := root("test", "-f", "/etc/wireguard/"+admin+".conf"); err != nil {
		t.Errorf("%s.conf is gone", admin)
	}
	if out, err := root("ip", "link", "show", "dev", old); err == nil {
		t.Errorf("%s is still there:\n%s", old, out)
	}
	for _, f := range []string{old + ".conf", old + ".key"} {
		if _, err := root("test", "-e", "/etc/wireguard/"+f); err == nil {
			t.Errorf("%s is still there", f)
		}
	}
}
