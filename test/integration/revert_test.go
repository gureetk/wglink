//go:build integration

package integration

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/wgconf"
)

// TestRevertTimer runs the undo timer under this machine's real systemd.
func TestRevertTimer(t *testing.T) {
	if os.Getenv("WGLINK_INTEGRATION_HOST") != "1" {
		t.Skip("set WGLINK_INTEGRATION_HOST=1 to run: it adds wg-quick and timer units to this machine")
	}
	ctx := context.Background()
	host := node.Node{Runner: runner.Local{Sudo: true}, Service: "systemd"}
	root := func(argv ...string) (string, error) {
		argv = append(sudo(), argv...)
		out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	// What the node sent back, checked for its private keys at the end.
	var seen strings.Builder
	var keys []string
	t.Cleanup(func() {
		for _, k := range keys {
			if strings.Contains(seen.String(), k) {
				t.Error("a private key leaked into what the node sent back")
			}
		}
	})
	for _, iface := range []string{"wgl-revert", "wgl-revert2", "wgl-revert3"} {
		cleanup := func() {
			root("systemctl", "stop", "wglink-revert-"+iface+".timer")
			root("systemctl", "disable", "--now", "wg-quick@"+iface)
			root("sh", "-c", "rm -f /etc/wireguard/"+iface+".* /etc/wireguard/."+iface+".revert")
			root(removeDropIn(iface)...)
		}
		cleanup()
		t.Cleanup(cleanup)
		if _, _, err := host.EnsureKey(ctx, iface); err != nil {
			t.Fatal(err)
		}
		key, err := root("cat", "/etc/wireguard/"+iface+".key")
		if err != nil || len(key) != 44 {
			t.Fatalf("reading the key of %s: %v", iface, err)
		}
		keys = append(keys, key)
	}
	write := func(w node.Write) error {
		got, err := host.Write(ctx, w)
		seen.Write(got)
		if err != nil {
			seen.WriteString(err.Error())
		}
		return err
	}
	confirm := func(iface string) error {
		err := host.Confirm(ctx, iface)
		if err != nil {
			seen.WriteString(err.Error())
		}
		return err
	}
	config := func(addr string, port uint16) []byte {
		return wgconf.Render(wgconf.Interface{Network: "revert", Addresses: []netip.Prefix{netip.MustParsePrefix(addr)}, ListenPort: port})
	}
	port := func(iface string) string {
		out, _ := root("wg", "show", iface, "listen-port")
		return out
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for start := time.Now(); !ok(); time.Sleep(250 * time.Millisecond) {
			if time.Since(start) > 30*time.Second {
				t.Fatalf("gave up waiting for %s", what)
			}
		}
	}

	if err := write(node.Write{Iface: "wgl-revert", Config: config("198.18.5.1/24", 51990)}); err != nil {
		t.Fatal(err)
	}
	if got := port("wgl-revert"); got != "51990" {
		t.Fatalf("listen port %q", got)
	}

	// Not confirmed: systemd puts the old config back.
	if err := write(node.Write{Iface: "wgl-revert", Config: config("198.18.5.1/24", 51991), Revert: 3 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if got := port("wgl-revert"); got != "51991" {
		t.Fatalf("listen port after the change %q", got)
	}
	waitFor("the timer to undo the change", func() bool { return port("wgl-revert") == "51990" })
	if err := confirm("wgl-revert"); err == nil || !strings.Contains(err.Error(), "already undid") {
		t.Errorf("confirm after the timer: %v", err)
	}

	// Confirmed: the timer is gone and the change stays.
	if err := write(node.Write{Iface: "wgl-revert", Config: config("198.18.5.1/24", 51992), Revert: 3 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if err := confirm("wgl-revert"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Second)
	if got := port("wgl-revert"); got != "51992" {
		t.Errorf("listen port after confirming %q", got)
	}
	if out, _ := root("systemctl", "is-active", "wglink-revert-wgl-revert.timer"); out == "active" {
		t.Error("the timer is still active")
	}

	// A new interface that isn't confirmed is taken down again.
	if err := write(node.Write{Iface: "wgl-revert2", Config: config("198.18.6.1/24", 51993), Revert: 3 * time.Second}); err != nil {
		t.Fatal(err)
	}
	// The script removes the config just after the interface goes.
	waitFor("the new interface and its config to go", func() bool {
		_, link := root("ip", "link", "show", "wgl-revert2")
		_, conf := root("test", "-e", "/etc/wireguard/wgl-revert2.conf")
		return link != nil && conf != nil
	})

	// A hub forwards whenever systemd starts it: as at boot, and when the
	// timer undoes a change that stopped it being a hub. On Ubuntu 26.04
	// a PostUp hook can't turn that on, and wg-quick then deletes it.
	hostForwardingOff(t)
	hub := func(port uint16, forward bool) []byte {
		return wgconf.Render(wgconf.Interface{Network: "revert", Addresses: []netip.Prefix{netip.MustParsePrefix("198.18.7.1/24")}, ListenPort: port, Forward: forward})
	}
	forwarding := func() string {
		out, _ := root("cat", "/proc/sys/net/ipv4/conf/wgl-revert3/forwarding")
		return out
	}
	if err := write(node.Write{Iface: "wgl-revert3", Config: hub(51994, true)}); err != nil {
		t.Fatal(err)
	}
	if got := forwarding(); got != "1" {
		t.Errorf("a new hub's forwarding = %q", got)
	}
	if out, err := root("systemctl", "restart", "wg-quick@wgl-revert3"); err != nil {
		t.Fatalf("restarting the hub: %v\n%s", err, out)
	}
	if got := forwarding(); got != "1" {
		t.Errorf("forwarding after systemd restarted the hub = %q", got)
	}
	if err := write(node.Write{Iface: "wgl-revert3", Config: hub(51995, false), Revert: 3 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if got := forwarding(); got != "0" {
		t.Errorf("forwarding when no longer a hub = %q", got)
	}
	waitFor("the timer to undo the change", func() bool { return port("wgl-revert3") == "51994" })
	if got := forwarding(); got != "1" {
		t.Errorf("forwarding after the timer made it a hub again = %q", got)
	}
	if out, _ := root("systemctl", "is-active", "wg-quick@wgl-revert3"); out != "active" {
		t.Errorf("wg-quick@wgl-revert3 is %s", out)
	}
}
