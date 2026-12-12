//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestHub checks that spokes reach each other through the hub, which
// forwards between them.
func TestHub(t *testing.T) {
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.addExecNode("charlie", 3)
	l.wglink("connect", "alpha", "bravo", "charlie", "--name", "hub", "--hub", "alpha")
	l.wglink("apply", "--yes")
	addrs := l.addrs("hub")

	if peers := strings.Fields(l.mustOn("bravo", "wg", "show", "wg-hub", "peers")); len(peers) != 1 {
		t.Errorf("bravo should only have the hub as a peer: %v", peers)
	}
	if got := strings.TrimSpace(l.mustOn("alpha", "cat", "/proc/sys/net/ipv4/conf/wg-hub/forwarding")); got != "1" {
		t.Errorf("forwarding on the hub's interface = %q", got)
	}
	l.ping("bravo", addrs["charlie"])
	l.ping("charlie", addrs["bravo"])
	l.ping("bravo", addrs["alpha"])

	status, err := l.tryWglink("status", "--exit-code")
	if err != nil || !strings.Contains(status, "All 2 links are ok.") {
		t.Errorf("status: %v\n%s", err, status)
	}

	// A restart makes the interface anew, and it forwards again.
	before := l.ifindex("alpha", "wg-hub")
	l.wglink("net", "set", "hub", "--port", "51830")
	if out := l.wglink("apply", "--yes"); !strings.Contains(out, "alpha: restarted wg-hub") {
		t.Errorf("apply:\n%s", out)
	}
	if l.ifindex("alpha", "wg-hub") == before {
		t.Error("the hub's interface wasn't made anew")
	}
	if got := strings.TrimSpace(l.mustOn("alpha", "cat", "/proc/sys/net/ipv4/conf/wg-hub/forwarding")); got != "1" {
		t.Errorf("forwarding on the hub's interface after a restart = %q", got)
	}
	l.ping("bravo", addrs["charlie"])
	l.ping("charlie", addrs["bravo"])
}

// TestHubStartedByHand is the final check's s22 (F-01): a hub on a node
// without systemd that something other than wglink starts, as an rc script
// at boot or "wg-quick up" by hand, comes up without forwarding, and its
// spokes can't reach each other through it. plan lists it as a live
// change, status notes it, and apply turns forwarding on and changes
// nothing else: the interface isn't made anew, and the config and the
// state file stay as they are.
func TestHubStartedByHand(t *testing.T) {
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.addExecNode("charlie", 3)
	l.wglink("connect", "alpha", "bravo", "charlie", "--name", "hub", "--hub", "alpha")
	l.wglink("apply", "--yes")
	addrs := l.addrs("hub")
	l.ping("bravo", addrs["charlie"])
	forwarding := func() string {
		t.Helper()
		return strings.TrimSpace(l.mustOn("alpha", "cat", "/proc/sys/net/ipv4/conf/wg-hub/forwarding"))
	}

	l.mustOn("alpha", "wg-quick", "down", "wg-hub")
	l.mustOn("alpha", "wg-quick", "up", "wg-hub")
	if got := forwarding(); got != "0" {
		t.Fatalf("forwarding after wg-quick up = %q", got)
	}
	if out, err := l.on("bravo", "ping", "-c", "2", "-W", "1", addrs["charlie"]); err == nil {
		t.Errorf("bravo reaches charlie through a hub that doesn't forward:\n%s", out)
	}

	out, err := l.tryWglink("plan", "--exit-code")
	if code := exitCode(err); code != 2 || !strings.Contains(out, "~ alpha") || !strings.Contains(out, "forwarding is off, turn it on (live)") || !strings.Contains(out, "0 to create, 1 to change live, 0 to restart, 0 to remove.") {
		t.Errorf("plan --exit-code = %d:\n%s", code, out)
	}
	out, err = l.tryWglink("status", "--exit-code")
	if code := exitCode(err); code != 2 || !strings.Contains(out, "up, forwarding is off") || !strings.Contains(out, "alpha's wg-hub is a hub that doesn't forward") {
		t.Errorf("status --exit-code = %d:\n%s", code, out)
	}

	conf := l.nodeFile("alpha", "wg-hub.conf")
	state, err := os.ReadFile(filepath.Join(l.dir, "wglink.state.json"))
	if err != nil {
		t.Fatal(err)
	}
	index := l.ifindex("alpha", "wg-hub")
	out = l.wglink("apply", "--yes")
	if !strings.Contains(out, "alpha: turned on forwarding for wg-hub") || strings.Contains(out, "restarted") || strings.Contains(out, "updated") {
		t.Errorf("apply:\n%s", out)
	}
	if got := forwarding(); got != "1" {
		t.Errorf("forwarding after apply = %q", got)
	}
	if l.ifindex("alpha", "wg-hub") != index || l.nodeFile("alpha", "wg-hub.conf") != conf {
		t.Error("apply made the interface anew or rewrote its config")
	}
	if now, _ := os.ReadFile(filepath.Join(l.dir, "wglink.state.json")); string(now) != string(state) {
		t.Error("apply changed the state file")
	}
	l.ping("bravo", addrs["charlie"])
	l.ping("charlie", addrs["bravo"])

	if out, err := l.tryWglink("plan", "--exit-code"); err != nil || !strings.Contains(out, "Everything is up to date.") {
		t.Errorf("plan --exit-code after apply: %v\n%s", err, out)
	}
	if out, err := l.tryWglink("status", "--exit-code"); err != nil || strings.Contains(out, "forward") {
		t.Errorf("status --exit-code after apply: %v\n%s", err, out)
	}
}

// TestHubSystemd runs a hub on this machine, through its real systemd, as
// an SSH node: its interface forwards after apply creates or restarts it,
// confirmed over a new connection each time, and after systemd starts it
// alone, as at boot. On Ubuntu 26.04, AppArmor's profile for wg-quick stops
// wg-quick's hooks from turning forwarding on. It runs only with
// WGLINK_INTEGRATION_HOST=1 (in CI), where systemd is PID 1.
func TestHubSystemd(t *testing.T) {
	if os.Getenv("WGLINK_INTEGRATION_HOST") != "1" {
		t.Skip("set WGLINK_INTEGRATION_HOST=1 to run: it adds a wg-quick unit and a drop-in for it to this machine")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		t.Skip("systemd is not running this machine")
	}
	const iface = "wg-hubsys"
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.addSSHHostNode("host", iface)
	hostForwardingOff(t)
	l.wglink("connect", "alpha", "bravo", "host", "--name", "hubsys", "--hub", "host")
	forwards := func(t *testing.T, want string) {
		t.Helper()
		if got, _ := l.in(t).tryRoot("cat", "/proc/sys/net/ipv4/conf/"+iface+"/forwarding"); strings.TrimSpace(got) != want {
			t.Errorf("forwarding on the host's %s = %q, want %s", iface, strings.TrimSpace(got), want)
		}
	}
	// The hub and the spokes reach each other; the hub pings first, as
	// a spoke would wait for its old session to time out after the hub
	// restarted. The spokes reaching each other through the hub needs this
	// machine's firewall to pass forwarded packets, which wglink leaves
	// alone, and Docker, as on CI runners, drops them. TestHub covers that,
	// with the hub in a namespace of its own.
	var addrs map[string]string
	reached := func(t *testing.T) {
		t.Helper()
		l := l.in(t)
		for _, spoke := range []string{"alpha", "bravo"} {
			l.ping("host", addrs[spoke])
			l.ping(spoke, addrs["host"])
		}
	}

	if out := l.wglink("apply", "--yes"); !strings.Contains(out, "host: created "+iface) {
		t.Fatalf("apply:\n%s", out)
	}
	addrs = l.addrs("hubsys")
	forwards(t, "1")
	reached(t)

	t.Run("systemd starts it alone", func(t *testing.T) {
		l.in(t).root("systemctl", "restart", "wg-quick@"+iface)
		forwards(t, "1")
		reached(t)
	})

	t.Run("apply restarts it", func(t *testing.T) {
		l := l.in(t)
		l.wglink("net", "set", "hubsys", "--port", "51832")
		if out := l.wglink("apply", "--yes"); !strings.Contains(out, "host: restarted "+iface) {
			t.Errorf("apply:\n%s", out)
		}
		forwards(t, "1")
		reached(t)
	})

	t.Run("no longer the hub", func(t *testing.T) {
		l := l.in(t)
		l.wglink("net", "set", "hubsys", "--hub", "none")
		if out := l.wglink("apply", "--yes"); !strings.Contains(out, "host: restarted "+iface) {
			t.Errorf("apply:\n%s", out)
		}
		forwards(t, "0")
		if _, err := l.tryRoot("test", "-e", dropIn(iface)); err == nil {
			t.Errorf("%s is still there", dropIn(iface))
		}
		l.root("systemctl", "restart", "wg-quick@"+iface)
		forwards(t, "0")
		l.ping("alpha", addrs["bravo"]) // directly now
		reached(t)
	})
}
