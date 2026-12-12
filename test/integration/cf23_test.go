//go:build integration

package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/wgconf"
)

// TestHandEditedInterfaceSection (CF-23) runs with the real wg-quick. A
// PostUp is added by hand to alpha's [Interface] and the interface
// restarted, so that the hook runs: it sets the MTU to 1300. Before, plan
// wrote the file back and loaded it live, and the MTU stayed 1300; now the
// interface is restarted, without the hook, and gets wg-quick's own MTU.
func TestHandEditedInterfaceSection(t *testing.T) {
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.wglink("connect", "alpha", "bravo", "--name", "lab")
	l.wglink("apply", "--yes")
	addrs := l.addrs("lab")
	conf := l.nodeFile("alpha", "wg-lab.conf")
	mtu := func() string {
		out := l.mustOn("alpha", "ip", "-o", "link", "show", "wg-lab")
		_, after, _ := strings.Cut(out, " mtu ")
		return strings.Fields(after + " ?")[0]
	}
	before := mtu()

	l.root("sed", "-i", "/^ListenPort = /a PostUp = ip link set %i mtu 1300", filepath.Join(l.nodes["alpha"].wgDir, "wg-lab.conf"))
	l.mustOn("alpha", "wg-quick", "down", "wg-lab")
	l.mustOn("alpha", "wg-quick", "up", "wg-lab")
	if got := mtu(); got != "1300" {
		t.Fatalf("the hook didn't run: mtu %s", got)
	}
	plan := l.wglink("plan")
	if !strings.Contains(plan, "settings in [Interface] that wglink doesn't write (restart)") || strings.Contains(plan, "1300") {
		t.Errorf("plan:\n%s", plan)
	}
	l.wglink("apply", "--yes")
	if got := l.nodeFile("alpha", "wg-lab.conf"); got != conf {
		// The public form only: the config holds alpha's private key.
		t.Errorf("alpha's config isn't back; public form:\n%s", wgconf.Public([]byte(got)))
	}
	if got := mtu(); got != before {
		t.Errorf("mtu %s after apply, %s before the edit", got, before)
	}
	l.pingAll([]string{"alpha", "bravo"}, addrs)
	if plan := l.wglink("plan"); !strings.Contains(plan, "Everything is up to date.") {
		t.Errorf("plan after apply:\n%s", plan)
	}
}

// TestHandEditedHub (CF-23, the Stage 4 sign-off's TestSignoffCF23Hub)
// hand-edits a hub's [Interface] (a PostUp that sets the MTU, and a
// comment) and restarts it by hand, as an admin would. The hub's
// forwarding is off after that restart, since wglink turns it on outside
// wg-quick. apply must restart it: the MTU is wg-quick's again, the hub
// forwards, and the spokes reach each other. A comment added in a [Peer]
// section stays a live change.
func TestHandEditedHub(t *testing.T) {
	l := newLab(t)
	hostForwardingOff(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.addExecNode("charlie", 3)
	l.wglink("connect", "alpha", "bravo", "charlie", "--name", "hub", "--hub", "alpha")
	l.wglink("apply", "--yes")
	addrs := l.addrs("hub")
	conf := l.nodeFile("alpha", "wg-hub.conf")
	mtu := func() string {
		out := l.mustOn("alpha", "ip", "-o", "link", "show", "wg-hub")
		_, after, _ := strings.Cut(out, " mtu ")
		return strings.Fields(after + " ?")[0]
	}
	fwd := func() string {
		return strings.TrimSpace(l.mustOn("alpha", "cat", "/proc/sys/net/ipv4/conf/wg-hub/forwarding"))
	}
	before := mtu()
	l.ping("bravo", addrs["charlie"])
	edited := strings.Replace(conf, "\nListenPort = ", "\nPostUp = ip link set %i mtu 1300\n# by hand\nListenPort = ", 1)
	if edited == conf {
		t.Fatal("no ListenPort line in the hub's config")
	}
	l.setNodeFile("alpha", "wg-hub.conf", edited)
	l.mustOn("alpha", "wg-quick", "down", "wg-hub")
	l.mustOn("alpha", "wg-quick", "up", "wg-hub")
	if mtu() != "1300" || fwd() != "0" {
		t.Fatalf("after the hand restart: mtu %s, forwarding %s", mtu(), fwd())
	}
	// The hand restart left forwarding off too, and the plan says so (F-01);
	// the restart turns it on with the rest.
	plan := l.wglink("plan")
	if !strings.Contains(plan, "settings in [Interface] that wglink doesn't write, forwarding is off, turn it on (restart)") || strings.Contains(plan, "1300") || strings.Contains(plan, "by hand") {
		t.Errorf("plan doesn't restart the hub, or shows the edit:\n%s", plan)
	}
	index := l.ifindex("alpha", "wg-hub")
	l.wglink("apply", "--yes")
	if l.ifindex("alpha", "wg-hub") == index {
		t.Errorf("the hub wasn't restarted")
	}
	if got := l.nodeFile("alpha", "wg-hub.conf"); got != conf {
		t.Errorf("the hub's config isn't back")
	}
	if mtu() != before || fwd() != "1" {
		t.Errorf("after apply: mtu %s (was %s), forwarding %s", mtu(), before, fwd())
	}
	// The spokes' sessions are with the hub's earlier interface: the hub
	// starts new ones first.
	l.ping("alpha", addrs["bravo"])
	l.ping("alpha", addrs["charlie"])
	l.pingAll([]string{"bravo", "charlie"}, addrs)
	if plan := l.wglink("plan"); !strings.Contains(plan, "Everything is up to date.") {
		t.Errorf("plan after apply:\n%s", plan)
	}

	// A comment in a [Peer] section: live, no restart.
	edited = strings.Replace(conf, "\n[Peer]\n# bravo\n", "\n[Peer]\n# bravo\n# by hand\n", 1)
	if edited == conf {
		t.Fatal("no [Peer] for bravo in the hub's config")
	}
	l.setNodeFile("alpha", "wg-hub.conf", edited)
	plan = l.wglink("plan")
	index = l.ifindex("alpha", "wg-hub")
	l.wglink("apply", "--yes")
	if l.ifindex("alpha", "wg-hub") != index || strings.Contains(plan, "(restart)") {
		t.Errorf("a comment in [Peer] restarted the hub:\n%s", plan)
	}
	if got := l.nodeFile("alpha", "wg-hub.conf"); got != conf {
		t.Errorf("the hub's config isn't back")
	}
	l.pingAll([]string{"bravo", "charlie"}, addrs)
}
