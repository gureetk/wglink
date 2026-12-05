//go:build integration

package integration

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Tests for CF-07 with real WireGuard: a node in two inventories, each a
// directory with its own wglink.yaml and state file. What one inventory
// set up on the node is not the other's to remove, rewrite or build on.

// otherInventory returns the lab with a second, empty inventory directory.
// Its nodes are the lab's machines, so the leak check covers both.
func (l *lab) otherInventory() *lab {
	c := *l
	c.dir = l.t.TempDir()
	c.wglink("init")
	l.t.Cleanup(c.checkLeaks)
	return &c
}

// addExisting adds one of the lab's machines to the lab's inventory.
func (l *lab) addExisting(name string) {
	nd := l.nodes[name]
	l.wglink("node", "add", name, "--exec", nd.run[0], "--endpoint", nd.lan, "--service", "none")
}

// TestTwoInventories: alpha is in network lab of one inventory, with bravo,
// and in network home of another, with charlie. Before, the second
// inventory's plan listed "- alpha wg-lab   network removed from
// wglink.yaml" and gave home the subnet lab already had on alpha, and its
// "apply --yes" deleted alpha's wg-lab and the private key. The first
// inventory's next plan then wanted wg-home gone.
func TestTwoInventories(t *testing.T) {
	first := newLab(t)
	first.addExecNode("alpha", 1)
	first.addExecNode("bravo", 2)
	first.wglink("connect", "alpha", "bravo", "--name", "lab")
	first.wglink("apply", "--yes")
	first.ping("bravo", first.addrs("lab")["alpha"])
	alpha := first.nodes["alpha"]
	pub := strings.TrimSpace(first.mustOn("alpha", "wg", "show", "wg-lab", "public-key"))
	index := first.ifindex("alpha", "wg-lab")
	key := first.nodeFile("alpha", "wg-lab.key")
	conf := first.nodeFile("alpha", "wg-lab.conf")

	// labIntact checks that alpha's wg-lab is the interface the first
	// inventory made, with its key and config, and still carries traffic.
	labIntact := func(t *testing.T, when string) {
		t.Helper()
		if got, err := first.on("alpha", "wg", "show", "wg-lab", "public-key"); err != nil || strings.TrimSpace(got) != pub {
			t.Errorf("%s, alpha's wg-lab has key %q, had %s (%v)", when, strings.TrimSpace(got), pub, err)
		}
		if got, err := first.on("alpha", "cat", "/sys/class/net/wg-lab/ifindex"); err != nil || strings.TrimSpace(got) != index {
			t.Errorf("%s, alpha's wg-lab was deleted or replaced: ifindex %q, was %s (%v)", when, strings.TrimSpace(got), index, err)
		}
		for file, was := range map[string]string{"wg-lab.key": key, "wg-lab.conf": conf} {
			if got, err := first.tryRoot("cat", filepath.Join(alpha.wgDir, file)); err != nil || got != was {
				t.Errorf("%s, alpha's %s changed or is gone (%v)", when, file, err)
			}
		}
		first.in(t).ping("bravo", first.addrs("lab")["alpha"])
	}

	second := first.otherInventory()
	second.netnsNode("charlie", 3)
	second.addExisting("alpha")
	second.addExisting("charlie")
	second.wglink("connect", "alpha", "charlie", "--name", "home")

	out := second.wglink("plan")
	if strings.Contains(out, "\nremove\n") || !strings.Contains(out, "2 to create, 0 to change live, 0 to restart, 0 to remove.") {
		t.Errorf("the second inventory's plan removes something:\n%s", out)
	}
	if !strings.Contains(out, "alpha: wg-lab there has wglink's marker, for a network named lab, but this inventory's state file doesn't record it") ||
		!strings.Contains(out, `"wglink apply --node alpha --prune wg-lab"`) {
		t.Errorf("the second inventory's plan doesn't list alpha's wg-lab:\n%s", out)
	}
	// lab holds 10.99.0.0/24 and UDP port 51820 on alpha.
	if m := regexp.MustCompile(`network home   wg-home   (\S+)   udp/(\d+)`).FindStringSubmatch(out); m == nil || m[1] != "10.99.1.0/24" || m[2] != "51821" {
		t.Errorf("the second inventory's plan gives home %v, want 10.99.1.0/24 and udp/51821, past what lab has on alpha:\n%s", m, out)
	}
	out = second.wglink("apply", "--yes")
	if strings.Contains(out, "removed") {
		t.Errorf("the second inventory's apply removed something:\n%s", out)
	}
	labIntact(t, "after the second inventory's apply")
	second.ping("charlie", second.addrs("home")["alpha"])

	// Each inventory is up to date, and lists the other's interface.
	for name, c := range map[string]struct {
		l      *lab
		theirs string
	}{"first": {first, "wg-home"}, "second": {second, "wg-lab"}} {
		out := c.l.wglink("plan")
		if !strings.Contains(out, "Everything is up to date.") || strings.Contains(out, "\nremove\n") || !strings.Contains(out, "alpha: "+c.theirs+" there has wglink's marker") {
			t.Errorf("the %s inventory's plan afterwards:\n%s", name, out)
		}
	}

	// A third inventory calls its network lab too. The config on alpha
	// has the marker it would write itself, and still isn't its own.
	t.Run("the same network name", func(t *testing.T) {
		third := first.in(t).otherInventory()
		third.netnsNode("delta", 4)
		third.addExisting("alpha")
		third.addExisting("delta")
		third.wglink("connect", "alpha", "delta", "--name", "lab")
		out, err := third.tryWglink("plan")
		if unreachable(out, "alpha") {
			t.Fatalf("plan couldn't reach alpha (%v):\n%s", err, out)
		}
		if !slices.ContainsFunc(planProblems(out), func(p string) bool {
			return strings.Contains(p, "alpha: wg-lab.conf there has wglink's marker") && strings.Contains(p, "--adopt") && strings.Contains(p, "wglink state rebuild")
		}) {
			t.Errorf("the third inventory's plan names no problem with alpha's wg-lab.conf (%v):\n%s", err, out)
		}
		if out, err := third.tryWglink("apply", "--yes"); err == nil {
			t.Errorf("the third inventory's apply went ahead:\n%s", out)
		}
		labIntact(t, "after the third inventory's apply")
	})

	// --prune is how an inventory removes what it has no record of, by
	// name. Here the first inventory removes the second one's wg-home on
	// alpha, and nothing else.
	t.Run("prune", func(t *testing.T) {
		first, second := first.in(t), second.in(t)
		out := first.wglink("plan", "--prune", "wg-home")
		if !strings.Contains(out, "- alpha wg-home   has wglink's marker, for a network named home, but isn't in this inventory's state file; removed because of --prune") ||
			!strings.Contains(out, "0 to create, 0 to change live, 0 to restart, 1 to remove.") {
			t.Errorf("the first inventory's plan --prune wg-home:\n%s", out)
		}
		if _, err := first.on("alpha", "ip", "link", "show", "dev", "wg-home"); err != nil {
			t.Fatalf("plan --prune removed alpha's wg-home: %v", err)
		}
		if out := first.wglink("apply", "--yes", "--node", "alpha", "--prune", "wg-home"); !strings.Contains(out, "alpha: removed wg-home") {
			t.Errorf("the first inventory's apply --prune wg-home:\n%s", out)
		}
		if out, err := first.on("alpha", "ip", "link", "show", "dev", "wg-home"); err == nil {
			t.Errorf("alpha still has wg-home:\n%s", out)
		}
		for _, f := range []string{"wg-home.conf", "wg-home.key"} {
			if _, err := first.tryRoot("test", "-e", filepath.Join(alpha.wgDir, f)); err == nil {
				t.Errorf("alpha still has /etc/wireguard/%s", f)
			}
		}
		if _, err := second.on("charlie", "ip", "link", "show", "dev", "wg-home"); err != nil {
			t.Errorf("charlie lost wg-home, which no plan named: %v", err)
		}
		labIntact(t, "after pruning wg-home")
		if out := first.wglink("plan"); !strings.Contains(out, "Everything is up to date.") || strings.Contains(out, "has wglink's marker") {
			t.Errorf("the first inventory's plan after pruning:\n%s", out)
		}
		// The second inventory still records alpha, and puts wg-home back.
		second.wglink("apply", "--yes")
		second.ping("charlie", second.addrs("home")["alpha"])
		labIntact(t, "after the second inventory put wg-home back")
	})
}
