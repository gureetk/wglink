//go:build integration

package integration

import (
	"path/filepath"
	"strings"
	"testing"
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
		t.Errorf("alpha's config:\n%s", got)
	}
	if got := mtu(); got != before {
		t.Errorf("mtu %s after apply, %s before the edit", got, before)
	}
	l.pingAll([]string{"alpha", "bravo"}, addrs)
	if plan := l.wglink("plan"); !strings.Contains(plan, "Everything is up to date.") {
		t.Errorf("plan after apply:\n%s", plan)
	}
}
