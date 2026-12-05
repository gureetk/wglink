package engine

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/state"
	"github.com/gureetk/wglink/internal/wgconf"
)

// CF-07: wglink's marker names a network, not an inventory. A node can be
// in two inventories, each a directory with its own wglink.yaml and state
// file, and what one of them set up there is not the other's to remove,
// rewrite or build on. Only what an inventory's own state file records is
// its own.

// otherInventory is a second inventory directory whose nodes are the same
// machines as l's.
func (l *lab) otherInventory() *lab {
	return &lab{t: l.t, dir: l.t.TempDir(), fakes: l.fakes, fresh: l.fresh}
}

// said reports whether one of msgs has every word of want in it.
func said(msgs []string, want ...string) bool {
	return slices.ContainsFunc(msgs, func(msg string) bool {
		return !slices.ContainsFunc(want, func(w string) bool { return !strings.Contains(msg, w) })
	})
}

// snapshot is every file in a fake's config directory with its content.
func snapshot(t testing.TB, l *lab, nodeName string) string {
	t.Helper()
	var b strings.Builder
	for _, name := range files(t, l.fakes[nodeName]) {
		body, err := os.ReadFile(filepath.Join(l.fakes[nodeName].Dir, name))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s: %s\n", name, body)
	}
	return b.String()
}

// clearLog forgets the stub calls made on a fake so far.
func clearLog(l *lab, nodeName string) { os.Remove(filepath.Join(l.fakes[nodeName].Stub, "log")) }

// sameMember reports whether the state file has the same address, key and
// config hash for two members.
func sameMember(a, b *state.Member) bool {
	return a != nil && b != nil && a.IP == b.IP && a.PubKey == b.PubKey && a.Applied == b.Applied
}

// loadState reads the lab's state file.
func (l *lab) loadState() *state.State {
	l.t.Helper()
	st, err := state.Load(l.dir)
	if err != nil {
		l.t.Fatal(err)
	}
	return st
}

const (
	homeNet  = base + "  home: {members: [pve1, pi]}\n"
	labThree = base + "  lab: {members: [pve1, nas, pi]}\n"
	// markerWarning is how a plan lists a config with wglink's marker that
	// the inventory's state file doesn't record.
	markerWarning = "has wglink's marker"
)

// TestOtherInventory is the finding: pve1 is in network lab of one
// inventory and in network home of another. Before, the second inventory's
// plan listed "- pve1 wg-lab   network removed from wglink.yaml", and its
// apply deleted the first one's interface and private key on pve1. Then the
// first inventory's plan wanted wg-home gone in turn.
func TestOtherInventory(t *testing.T) {
	first := newLab(t, "pve1", "nas", "pi")
	first.apply(labNet, Options{})
	second := first.otherInventory()
	before := snapshot(t, first, "pve1")
	clearLog(first, "pve1")

	s, p := second.plan(homeNet, Options{})
	if len(p.Problems) > 0 || len(p.Removals) > 0 {
		t.Fatalf("the second inventory's plan:\n%s", render(p))
	}
	if _, _, _, remove := p.Changes(); remove != 0 {
		t.Errorf("%d to remove", remove)
	}
	// The interface is listed, with the way to remove it if it is a leftover.
	if !said(p.Warnings, "pve1: wg-lab there "+markerWarning+", for a network named lab,", "this inventory's state file doesn't record it",
		"wglink leaves it alone", "may be another inventory's", `"wglink apply --node pve1 --prune wg-lab"`) || len(p.Warnings) != 1 {
		t.Errorf("warnings: %q", p.Warnings)
	}
	if err := s.Apply(ctx, p, func(string, ...any) {}); err != nil {
		t.Fatal(err)
	}
	if got := snapshot(t, first, "pve1"); !strings.HasPrefix(got, "wg-home.conf: ") || !strings.HasSuffix(got, before) || !strings.Contains(got, "\nwg-home.key: ") {
		t.Errorf("files on pve1 after the second inventory's apply:\n%s\nbefore:\n%s", got, before)
	}
	if log := first.fakes["pve1"].Log(); strings.Contains(log, "wg-lab") || !first.fakes["pve1"].Up("wg-lab") || !first.fakes["pve1"].Up("wg-home") {
		t.Errorf("the second inventory's apply touched wg-lab on pve1:\n%s", log)
	}

	// Neither inventory wants the other's interface gone afterwards, and
	// each still lists it.
	for name, c := range map[string]struct {
		l            *lab
		yaml, theirs string
	}{"first": {first, labNet, "wg-home"}, "second": {second, homeNet, "wg-lab"}} {
		_, p := c.l.plan(c.yaml, Options{})
		if !p.Empty() || len(p.Problems) > 0 || len(p.Removals) > 0 || !said(p.Warnings, "pve1: "+c.theirs+" there "+markerWarning) {
			t.Errorf("the %s inventory's plan afterwards:\n%s", name, render(p))
		}
	}
}

// TestSameNetworkNameInOtherInventory: both inventories call their network
// lab, so the config on pve1 has the very marker the second inventory would
// write. Before, its plan was "~ pve1 add peer pi, remove peer nas (live)"
// with no problem or warning, and its apply rewrote the first inventory's
// interface. The same goes for another network given the same interface
// name.
func TestSameNetworkNameInOtherInventory(t *testing.T) {
	for _, c := range []struct {
		name, yaml, network string
		rebuild             bool // the problem names "wglink state rebuild"
	}{
		{"the same network name", base + "  lab: {members: [pve1, pi]}\n", "lab", true},
		{"the same interface name", base + "  home: {iface: wg-lab, members: [pve1, pi]}\n", "home", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			first := newLab(t, "pve1", "nas", "pi")
			first.apply(labNet, Options{})
			second := first.otherInventory()
			clearLog(first, "pve1")

			want := []string{"pve1: wg-lab.conf there " + markerWarning + ", for a network named lab,", "this inventory's state file doesn't record it",
				"may be another inventory's", "wglink won't change it", "rerun with --adopt to take it over", `"wglink net set ` + c.network + ` --iface NAME"`}
			refused(t, second, c.yaml, Options{}, "pve1", want...)
			_, p := second.plan(c.yaml, Options{})
			if len(p.Problems) != 1 || strings.Contains(p.Problems[0], "wglink state rebuild") != c.rebuild {
				t.Errorf("problems: %q", p.Problems)
			}
			if said(p.Warnings, markerWarning) {
				t.Errorf("listed among the interfaces to leave alone as well: %q", p.Warnings)
			}

			// --adopt takes the interface over, and the plan says so.
			_, p = second.plan(c.yaml, Options{Adopt: true})
			m := members(p, c.network)["pve1"]
			if len(p.Problems) > 0 || m.Action == Keep || len(m.Reasons) == 0 || m.Reasons[0] != "take over a config this inventory has no record of" {
				t.Fatalf("plan with --adopt:\n%s", render(p))
			}
			second.apply(c.yaml, Options{Adopt: true})
			if conf := first.conf("pve1", "wg-lab"); !strings.Contains(conf, "# pi\n") || strings.Contains(conf, "# nas\n") || !strings.Contains(conf, "(network "+c.network+")") {
				t.Errorf("pve1's wg-lab.conf after --adopt:\n%s", conf)
			}
			// It is the second inventory's from then on.
			if _, p := second.plan(c.yaml, Options{}); !p.Empty() || len(p.Problems) > 0 {
				t.Errorf("the second inventory's plan after adopting:\n%s", render(p))
			}

			// What the first inventory sees then. Under another network's
			// marker the config is no longer its own, though the state
			// file still has the name and the member. Under the same
			// marker, and with the key --adopt kept, nothing tells the two
			// apart: the plan shows the config as changed on the node.
			_, p = first.plan(labNet, Options{})
			m = members(p, "lab")["pve1"]
			if c.rebuild {
				if len(p.Problems) > 0 || m.Action == Keep || !m.Drift {
					t.Errorf("the first inventory's plan after the other adopted:\n%s", render(p))
				}
			} else if len(p.Problems) != 1 || !said(p.Problems, "pve1: wg-lab.conf there "+markerWarning+", for a network named home,", "--adopt") || said(p.Problems, "wglink state rebuild") {
				t.Errorf("the first inventory's plan after the other adopted:\n%s", render(p))
			}
		})
	}
}

// TestJoiningMemberFindsAnotherInventorysConfig: the second inventory has
// a network lab, as the first one has, and pve1 isn't in it yet. When pve1
// joins, the wg-lab.conf that the first inventory wrote there has the name
// and the marker of the second one's network. Its state file records lab,
// but not pve1 as a member of it.
func TestJoiningMemberFindsAnotherInventorysConfig(t *testing.T) {
	first := newLab(t, "pve1", "nas", "pi")
	first.apply(base+"  lab: {members: [pve1]}\n", Options{})
	second := first.otherInventory()
	second.apply(base+"  lab: {members: [nas, pi]}\n", Options{})
	clearLog(first, "pve1")
	refused(t, second, labThree, Options{}, "pve1", "pve1: wg-lab.conf there "+markerWarning+", for a network named lab,", "--adopt")
	if _, p := second.plan(labThree, Options{}); len(p.Problems) != 1 || len(p.Removals) > 0 {
		t.Errorf("the second inventory's plan:\n%s", render(p))
	}
}

// TestLostStateFile: without its state file, an inventory can't tell its
// own interfaces from another inventory's of the same name, so the plan
// stops and names both ways on: "state rebuild", which records what the
// nodes have, and --adopt, which writes each config again with a new key
// (D4, CF-22).
func TestLostStateFile(t *testing.T) {
	lose := func(l *lab) {
		t.Helper()
		if err := os.Remove(filepath.Join(l.dir, state.FileName)); err != nil {
			t.Fatal(err)
		}
	}
	for _, way := range []string{"state rebuild", "--adopt"} {
		t.Run(way, func(t *testing.T) {
			l := newLab(t, "pve1", "nas")
			l.apply(labNet, Options{})
			before := l.loadState()
			lose(l)
			for _, name := range []string{"pve1", "nas"} {
				clearLog(l, name)
				refused(t, l, labNet, Options{}, name, name+": wg-lab.conf there "+markerWarning, `"wglink state rebuild" records it again`, "--adopt")
			}
			if way == "state rebuild" {
				if _, err := l.session(labNet).Rebuild(ctx, nil); err != nil {
					t.Fatal(err)
				}
			} else {
				_, p := l.plan(labNet, Options{Adopt: true})
				for name, peer := range map[string]string{"pve1": "nas", "nas": "pve1"} {
					want := []string{"take over a config this inventory has no record of", "peer " + peer + ": new key", "new key, as --adopt always makes one"}
					if m := members(p, "lab")[name]; m.Action != Live || !m.NewKey || !slices.Equal(m.Reasons, want) {
						t.Errorf("%s with --adopt: %+v", name, m)
					}
				}
				if p.Empty() || len(p.Problems) > 0 {
					t.Fatalf("plan with --adopt:\n%s", render(p))
				}
				l.apply(labNet, Options{Adopt: true})
			}
			if _, p := l.plan(labNet, Options{}); !p.Empty() || len(p.Problems) > 0 {
				t.Errorf("plan after %s:\n%s", way, render(p))
			}
			after := l.loadState()
			for _, name := range []string{"pve1", "nas"} {
				a, b := after.Networks["lab"].Members[name], before.Networks["lab"].Members[name]
				if way == "--adopt" {
					// The same address, and a new key.
					if a == nil || a.IP != b.IP || a.PubKey == b.PubKey || a.Applied == "" {
						t.Errorf("%s recorded as %+v, was %+v", name, a, b)
					}
				} else if !sameMember(a, b) {
					t.Errorf("%s recorded as %+v, was %+v", name, a, b)
				}
			}
		})
	}
}

// TestNodeThatCameBack: pi is taken out of wglink.yaml, so the state file
// forgets it and the plan says to remove wg-lab there by hand. That isn't
// done, and pi is added again. Its wg-lab.conf is no longer recorded, so
// the plan stops at it like at any config it has no record of. Before, it
// was rewritten.
func TestNodeThatCameBack(t *testing.T) {
	const without = `version: 1
nodes:
  pve1: {exec: [x], endpoint: 192.168.1.10, service: systemd}
  nas: {exec: [x], endpoint: 192.168.1.20, service: systemd}
networks:
  lab: {members: [pve1, nas]}
`
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(labThree, Options{})
	l.apply(without, Options{})
	if l.loadState().Networks["lab"].Members["pi"] != nil {
		t.Fatal("pi is still in the state file")
	}
	clearLog(l, "pi")
	refused(t, l, labThree, Options{}, "pi", "pi: wg-lab.conf there "+markerWarning, `"wglink state rebuild" records it again`, "--adopt")
	l.apply(labThree, Options{Adopt: true})
	if _, p := l.plan(labThree, Options{}); !p.Empty() || len(p.Problems) > 0 || len(p.Warnings) > 0 {
		t.Errorf("not converged:\n%s", render(p))
	}
}

// TestPrune: the leftovers of a network that was deleted while the state
// file was lost are no longer removed by themselves, since nothing tells
// them from another inventory's interfaces. They are listed, and --prune
// with the interface's name removes them.
func TestPrune(t *testing.T) {
	const both = base + "  lab: {members: [pve1, nas]}\n  old: {members: [pve1, pi]}\n"
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(both, Options{})
	os.Remove(filepath.Join(l.dir, state.FileName))
	if _, err := l.session(labNet).Rebuild(ctx, nil); err != nil {
		t.Fatal(err)
	}
	recorded, _ := os.ReadFile(filepath.Join(l.dir, state.FileName))

	_, p := l.plan(labNet, Options{})
	if !p.Empty() || len(p.Problems) > 0 || len(p.Removals) > 0 || len(p.Warnings) != 1 ||
		!said(p.Warnings, "pve1: wg-old there "+markerWarning+", for a network named old,", `"wglink apply --node pve1 --prune wg-old"`) {
		t.Fatalf("plan without --prune:\n%s", render(p))
	}

	prune := Options{Prune: []string{"wg-old"}}
	_, p = l.plan(labNet, prune)
	const reason = "has wglink's marker, for a network named old, but isn't in this inventory's state file; removed because of --prune"
	if len(p.Problems) > 0 || len(p.Warnings) > 0 || len(p.Removals) != 1 {
		t.Fatalf("plan with --prune:\n%s", render(p))
	}
	if r := *p.Removals[0]; r != (Removal{Node: "pve1", Network: "old", Iface: "wg-old", Reason: reason, Unrecorded: true}) {
		t.Errorf("removal = %+v", r)
	}
	if out := render(p); !strings.Contains(out, "\n  - pve1 wg-old   "+reason+"\n") || !strings.Contains(out, "0 to create, 0 to change live, 0 to restart, 1 to remove.") {
		t.Errorf("plan with --prune:\n%s", out)
	}
	piBefore := snapshot(t, l, "pi")
	if log := l.apply(labNet, prune); !slices.Equal(log, []string{"pve1: removed wg-old"}) {
		t.Errorf("apply's log: %q", log)
	}
	if got := files(t, l.fakes["pve1"]); !slices.Equal(got, []string{"wg-lab.conf", "wg-lab.key"}) || l.fakes["pve1"].Up("wg-old") || !l.fakes["pve1"].Up("wg-lab") {
		t.Errorf("files on pve1 after pruning: %v", got)
	}
	// Pruning changes nothing in the state file: it wasn't recorded there.
	if after, _ := os.ReadFile(filepath.Join(l.dir, state.FileName)); string(after) != string(recorded) {
		t.Errorf("state file after pruning:\n%s\nbefore:\n%s", after, recorded)
	}
	// pi is in no network any more, so no plan asks it: its leftover stays.
	if got := snapshot(t, l, "pi"); got != piBefore {
		t.Errorf("files on pi:\n%s\nbefore:\n%s", got, piBefore)
	}
	// With nothing left to prune, the plan says so and changes nothing.
	_, p = l.plan(labNet, prune)
	if !p.Empty() || len(p.Problems) > 0 || !said(p.Warnings, "--prune wg-old:", "nothing is pruned") {
		t.Errorf("plan with nothing to prune:\n%s", render(p))
	}
}

// leftover puts a config with wglink's marker for network on a fake, with
// its key file, as another inventory or an earlier life of this one would
// have left it.
func leftover(l *lab, nodeName, iface, network string, key int) {
	f := l.fakes[nodeName]
	f.WriteFile(iface+".conf", string(wgconf.Render(wgconf.Interface{Network: network, Addresses: []netip.Prefix{netip.MustParsePrefix("10.44.0.1/24")}, ListenPort: 51900})))
	f.WriteFile(iface+".key", fmt.Sprintf("priv%038dA=\n", key))
}

// TestPruneOnlyWhatIsNamed: --prune removes the named interface on the
// nodes the plan may change, and nothing else: not another unrecorded
// interface, not one on a node --node leaves out, not one this inventory
// records, and not one under a name wglink.yaml gives the node, which
// --adopt is for.
func TestPruneOnlyWhatIsNamed(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	leftover(l, "pve1", "wg-x", "x", 1)
	leftover(l, "pve1", "wg-y", "y", 2)
	leftover(l, "nas", "wg-x", "x", 3)

	_, p := l.plan(labNet, Options{Nodes: []string{"pve1"}, Prune: []string{"wg-x"}})
	if len(p.Problems) > 0 || len(p.Removals) != 1 || p.Removals[0].Node != "pve1" || p.Removals[0].Iface != "wg-x" || !p.Removals[0].Unrecorded {
		t.Fatalf("plan --node pve1 --prune wg-x:\n%s", render(p))
	}
	if !said(p.Warnings, "pve1: wg-y there "+markerWarning) || !said(p.Warnings, "nas: wg-x there "+markerWarning) || len(p.Warnings) != 2 {
		t.Errorf("warnings: %q", p.Warnings)
	}
	// What the plan removes first no longer counts as in use; the rest does.
	if own := p.own["pve1"]; !own["wg-lab"] || !own["wg-x"] || own["wg-y"] {
		t.Errorf("own on pve1 = %v", own)
	}
	if own := p.own["nas"]; !own["wg-lab"] || own["wg-x"] {
		t.Errorf("own on nas = %v", own)
	}
	l.apply(labNet, Options{Nodes: []string{"pve1"}, Prune: []string{"wg-x"}})
	if got := files(t, l.fakes["pve1"]); !slices.Equal(got, []string{"wg-lab.conf", "wg-lab.key", "wg-y.conf", "wg-y.key"}) {
		t.Errorf("files on pve1: %v", got)
	}
	if got := files(t, l.fakes["nas"]); !slices.Equal(got, []string{"wg-lab.conf", "wg-lab.key", "wg-x.conf", "wg-x.key"}) {
		t.Errorf("files on nas: %v", got)
	}

	// An interface the state file records isn't --prune's to remove.
	_, p = l.plan(labNet, Options{Prune: []string{"wg-lab"}})
	if !p.Empty() || len(p.Removals) > 0 || !said(p.Warnings, "--prune wg-lab:", "nothing is pruned") {
		t.Errorf("plan --prune wg-lab:\n%s", render(p))
	}

	// Nor is a config in the way of one of this inventory's own networks.
	second := l.otherInventory()
	theirs := base + "  lab: {members: [pve1, nas]}\n"
	_, p = second.plan(theirs, Options{Prune: []string{"wg-lab"}})
	if len(p.Problems) != 2 || !said(p.Problems, "pve1: wg-lab.conf there "+markerWarning, "--adopt") || len(p.Removals) > 0 {
		t.Errorf("the second inventory's plan --prune wg-lab:\n%s", render(p))
	}

	for _, name := range []string{"-x", "wg/lab", "", "wg lab", "..", "waytoolonganame16"} {
		if _, err := l.session(labNet).Plan(ctx, Options{Prune: []string{name}}); err == nil || !strings.Contains(err.Error(), "--prune") {
			t.Errorf("--prune %q: %v", name, err)
		}
	}
}

// TestNoCommandForANameWglinkCantRemove: the names of the configs on a node
// are the node's text. The warning's command is one to copy and run, so it
// is given only for a name Remove takes, which has nothing a shell reads.
func TestNoCommandForANameWglinkCantRemove(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	for i, name := range []string{"x;reboot", "$(reboot)", "waytoolonganame16", "wg.old"} {
		leftover(l, "pve1", name, "x", i+1)
	}
	_, p := l.plan(labNet, Options{})
	if len(p.Problems) > 0 || len(p.Removals) > 0 || len(p.Warnings) != 4 {
		t.Fatalf("plan:\n%s", render(p))
	}
	for _, name := range []string{"x;reboot", "$(reboot)", "waytoolonganame16"} {
		if !said(p.Warnings, "pve1: "+name+" there "+markerWarning, "delete it there by hand: wglink removes no interface of that name") {
			t.Errorf("no warning for %s that says to delete it by hand: %q", name, p.Warnings)
		}
		if said(p.Warnings, "--prune "+name) {
			t.Errorf("a command with %s in it: %q", name, p.Warnings)
		}
	}
	// A name from before wglink narrowed the ones it creates is removable.
	if !said(p.Warnings, "pve1: wg.old there "+markerWarning, `"wglink apply --node pve1 --prune wg.old" removes it`) {
		t.Errorf("warnings: %q", p.Warnings)
	}
	l.apply(labNet, Options{Prune: []string{"wg.old"}})
	if got := files(t, l.fakes["pve1"]); slices.Contains(got, "wg.old.conf") || slices.Contains(got, "wg.old.key") || !slices.Contains(got, "x;reboot.conf") {
		t.Errorf("files on pve1: %v", got)
	}
}

// TestPruneKeepsOwnNetworkOfThatName: the second inventory has a network
// lab of its own on pve1, under another interface name. The first one's
// wg-lab there has a marker that names lab too, but not the key the second
// inventory's state file records for pve1, so it isn't taken for the second
// inventory's own under an old name. Pruning it leaves the second
// inventory's record of its own lab alone.
func TestPruneKeepsOwnNetworkOfThatName(t *testing.T) {
	first := newLab(t, "pve1", "nas", "pi")
	first.apply(labNet, Options{})
	second := first.otherInventory()
	theirs := base + "  lab: {iface: wglab, members: [pve1, pi]}\n"
	second.apply(theirs, Options{})
	before := second.loadState()

	_, p := second.plan(theirs, Options{})
	if !p.Empty() || len(p.Problems) > 0 || len(p.Removals) > 0 || !said(p.Warnings, "pve1: wg-lab there "+markerWarning) {
		t.Fatalf("the second inventory's plan:\n%s", render(p))
	}
	second.apply(theirs, Options{Prune: []string{"wg-lab"}})
	if got := files(t, first.fakes["pve1"]); !slices.Equal(got, []string{"wglab.conf", "wglab.key"}) {
		t.Errorf("files on pve1: %v", got)
	}
	after := second.loadState()
	if a, b := after.Networks["lab"].Members["pve1"], before.Networks["lab"].Members["pve1"]; !sameMember(a, b) || b.PubKey == "" {
		t.Errorf("pve1 in the second inventory's state: %+v, was %+v", a, b)
	}
	if _, p := second.plan(theirs, Options{}); !p.Empty() || len(p.Problems) > 0 || len(p.Warnings) > 0 {
		t.Errorf("the second inventory's plan after pruning:\n%s", render(p))
	}
}

// TestPruneKeepsOtherLinks: a leftover config under the name of a link that
// isn't a WireGuard interface, as "iface: tun0" left with older versions.
// Pruning it removes the files and leaves the link, and the plan says so.
func TestPruneKeepsOtherLinks(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	nas := l.fakes["nas"]
	nas.SetLink("tun0", "tun")
	leftover(l, "nas", "tun0", "lab", 9)

	// lab is this inventory's network, and nas a member of it, but tun0
	// has neither lab's recorded name nor nas's recorded key.
	_, p := l.plan(labNet, Options{})
	if !p.Empty() || len(p.Removals) > 0 || !said(p.Warnings, "nas: tun0 there "+markerWarning+", for a network named lab,") {
		t.Fatalf("plan:\n%s", render(p))
	}
	_, p = l.plan(labNet, Options{Prune: []string{"tun0"}})
	if len(p.Removals) != 1 || !p.Removals[0].KeepsLink || !p.Removals[0].Unrecorded ||
		!strings.HasSuffix(p.Removals[0].Reason, "removed because of --prune; only wglink's files go: the link tun0 there isn't a WireGuard interface and stays") {
		t.Fatalf("plan --prune tun0:\n%s", render(p))
	}
	log := l.apply(labNet, Options{Prune: []string{"tun0"}})
	if !slices.Contains(log, "nas: removed wglink's files for tun0; the link tun0 isn't a WireGuard interface, so it stays as it is") || !nas.Up("tun0") {
		t.Errorf("apply's log: %q; tun0 up: %v", log, nas.Up("tun0"))
	}
	if got := files(t, nas); !slices.Equal(got, []string{"wg-lab.conf", "wg-lab.key"}) {
		t.Errorf("files on nas: %v", got)
	}
	if st := l.loadState(); st.Networks["lab"].Members["nas"] == nil {
		t.Error("pruning tun0 made the state file forget nas in lab")
	}
}

// counting counts the probes a runner is asked for, and fails those from
// the failFrom-th on, if set.
type counting struct {
	runner.Runner
	probes   *atomic.Int32
	failFrom int32
}

func (r counting) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	if strings.Contains(string(stdin), "\n# Reports what wglink needs to know about this node.") {
		if n := r.probes.Add(1); r.failFrom > 0 && n >= r.failFrom {
			return nil, &runner.ExitError{Target: "fake", Code: 255, Stderr: "ssh: connection lost (injected)"}
		}
	}
	return r.Runner.Run(ctx, argv, stdin)
}

// countingSession is session, counting each node's probes.
func (l *lab) countingSession(yaml string, failFrom map[string]int32) (*Session, map[string]*atomic.Int32) {
	l.t.Helper()
	s := l.session(yaml)
	probes := map[string]*atomic.Int32{}
	for name := range l.fakes {
		probes[name] = &atomic.Int32{}
	}
	s.newRunner = func(n *config.Node) (runner.Runner, error) {
		return counting{l.fakes[n.Name].Runner(), probes[n.Name], failFrom[n.Name]}, nil
	}
	return s, probes
}

// TestRenameLeftBehind is the interrupted rename. The state file records
// one interface name per network, and has the new one from the first new
// interface on. A member the renaming apply left out, with --node, as it
// must when the member is unreachable, still has the old interface. Before
// CF-07 that was found by its marker. Now it is found by the public key
// the state file records for the member, which the old interface's key file
// still holds.
func TestRenameLeftBehind(t *testing.T) {
	const renamed = base + "  lab: {iface: wglab, members: [pve1, nas, pi]}\n"
	for _, c := range []struct {
		name        string
		unreachable bool
	}{{"left out with --node", false}, {"unreachable", true}} {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas", "pi")
			l.apply(labThree, Options{})
			before := l.loadState().Networks["lab"]
			if c.unreachable {
				l.fakes["nas"].Fail("ssh: connect to host nas port 22: No route to host")
			}
			l.apply(renamed, Options{Nodes: []string{"pve1", "pi"}})
			os.Remove(filepath.Join(l.fakes["nas"].Stub, "unreachable"))
			if st := l.loadState().Networks["lab"]; st.Iface != "wglab" || !sameMember(st.Members["nas"], before.Members["nas"]) {
				t.Fatalf("state after the partial rename: iface %s, nas %+v (was %+v)", st.Iface, st.Members["nas"], before.Members["nas"])
			}
			if got := files(t, l.fakes["nas"]); !slices.Equal(got, []string{"wg-lab.conf", "wg-lab.key"}) {
				t.Fatalf("files on nas after the partial rename: %v", got)
			}

			s, probes := l.countingSession(renamed, nil)
			p, err := s.Plan(ctx, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Problems) > 0 || len(p.Removals) != 1 || said(p.Warnings, markerWarning) {
				t.Fatalf("plan after the partial rename:\n%s", render(p))
			}
			if r := *p.Removals[0]; r != (Removal{Node: "nas", Network: "lab", Iface: "wg-lab", Reason: "interface renamed to wglab", Renamed: true}) {
				t.Errorf("removal = %+v", r)
			}
			if m := members(p, "lab")["nas"]; m.Action != Create || m.Addr != before.Members["nas"].IP || !m.NewKey {
				t.Errorf("nas = %+v, want a new interface at %s", m, before.Members["nas"].IP)
			}
			// Only nas, which has a config under a name the state file
			// doesn't have, is asked a second time.
			if got := fmt.Sprint(probes["pve1"].Load(), probes["nas"].Load(), probes["pi"].Load()); got != "1 2 1" {
				t.Errorf("probes of pve1, nas and pi: %s", got)
			}
			if own := p.own["nas"]; !own["wg-lab"] || !own["wglab"] {
				t.Errorf("own on nas = %v", own)
			}

			log := l.apply(renamed, Options{})
			if !slices.Contains(log, "nas: removed wg-lab") {
				t.Errorf("apply's log: %q", log)
			}
			if got := files(t, l.fakes["nas"]); !slices.Equal(got, []string{"wglab.conf", "wglab.key"}) || l.fakes["nas"].Up("wg-lab") {
				t.Errorf("files on nas after the rename: %v", got)
			}
			after := l.loadState().Networks["lab"]
			for _, name := range []string{"pve1", "nas", "pi"} {
				if after.Members[name] == nil || after.Members[name].IP != before.Members[name].IP {
					t.Errorf("%s has %+v, had %s", name, after.Members[name], before.Members[name].IP)
				}
			}
			s, probes = l.countingSession(renamed, nil)
			if p, err := s.Plan(ctx, Options{}); err != nil || !p.Empty() || len(p.Problems) > 0 || len(p.Warnings) > 0 {
				t.Errorf("not converged (%v):\n%s", err, render(p))
			}
			if got := fmt.Sprint(probes["pve1"].Load(), probes["nas"].Load(), probes["pi"].Load()); got != "1 1 1" {
				t.Errorf("probes of pve1, nas and pi once converged: %s", got)
			}
		})
	}
}

// TestRenameLeftBehindNeedsTheKey: what makes the old interface this
// inventory's is the recorded key, nothing less. With another key in the
// old interface's key file, or none recorded, it is listed like any other
// interface the state file doesn't record, and --prune removes it. If the
// node can't be asked the second time, the plan says so.
func TestRenameLeftBehindNeedsTheKey(t *testing.T) {
	const renamed = base + "  lab: {iface: wglab, members: [pve1, nas, pi]}\n"
	partial := func(t *testing.T) *lab {
		l := newLab(t, "pve1", "nas", "pi")
		l.apply(labThree, Options{})
		l.apply(renamed, Options{Nodes: []string{"pve1", "pi"}})
		return l
	}
	unrecorded := func(t *testing.T, p *Plan) {
		t.Helper()
		if len(p.Removals) > 0 || !said(p.Warnings, "nas: wg-lab there "+markerWarning+", for a network named lab,", `--prune wg-lab"`) {
			t.Errorf("plan:\n%s", render(p))
		}
		if p.own["nas"]["wg-lab"] {
			t.Errorf("own on nas = %v", p.own["nas"])
		}
	}
	t.Run("another key", func(t *testing.T) {
		l := partial(t)
		l.fakes["nas"].WriteFile("wg-lab.key", "priv00000000000000000000000000000000000077A=\n")
		_, p := l.plan(renamed, Options{})
		unrecorded(t, p)
	})
	t.Run("no key recorded", func(t *testing.T) {
		l := partial(t)
		st := l.loadState()
		st.Networks["lab"].Members["nas"].PubKey = ""
		if err := st.Save(l.dir); err != nil {
			t.Fatal(err)
		}
		s, probes := l.countingSession(renamed, nil)
		p, err := s.Plan(ctx, Options{})
		if err != nil {
			t.Fatal(err)
		}
		unrecorded(t, p)
		if probes["nas"].Load() != 1 {
			t.Errorf("nas was probed %d times", probes["nas"].Load())
		}
		// --prune is the way out.
		l.apply(renamed, Options{Prune: []string{"wg-lab"}})
		if got := files(t, l.fakes["nas"]); !slices.Equal(got, []string{"wglab.conf", "wglab.key"}) {
			t.Errorf("files on nas: %v", got)
		}
	})
	t.Run("no key file", func(t *testing.T) {
		l := partial(t)
		os.Remove(filepath.Join(l.fakes["nas"].Dir, "wg-lab.key"))
		_, p := l.plan(renamed, Options{})
		unrecorded(t, p)
	})
	t.Run("another network's marker", func(t *testing.T) {
		l := partial(t)
		conf := l.conf("nas", "wg-lab")
		l.fakes["nas"].WriteFile("wg-lab.conf", strings.Replace(conf, "(network lab)", "(network home)", 1))
		_, p := l.plan(renamed, Options{})
		if len(p.Removals) > 0 || !said(p.Warnings, "nas: wg-lab there "+markerWarning+", for a network named home,") {
			t.Errorf("plan:\n%s", render(p))
		}
	})
	t.Run("second probe fails", func(t *testing.T) {
		l := partial(t)
		for _, scoped := range []bool{true, false} {
			s, _ := l.countingSession(renamed, map[string]int32{"nas": 2})
			opts := Options{}
			if !scoped {
				opts.Nodes = []string{"pve1"}
			}
			p, err := s.Plan(ctx, opts)
			if err != nil {
				t.Fatal(err)
			}
			unrecorded(t, p)
			if inProblems, inWarnings := said(p.Problems, "connection lost (injected)"), said(p.Warnings, "connection lost (injected)"); inProblems != scoped || inWarnings == scoped {
				t.Errorf("nas in the plan's scope: %v; problems %q, warnings %q", scoped, p.Problems, p.Warnings)
			}
		}
	})
}

// TestRenameBackBeforeFinishing: lab is renamed, the rename reaches only
// pve1, and the name is then changed back. nas still has its interface
// under the first name, which is the wanted one again, while the state
// file has the second: the recorded key is what makes it this inventory's,
// so the plan needs no --adopt for it.
func TestRenameBackBeforeFinishing(t *testing.T) {
	const renamed = base + "  lab: {iface: wglab, members: [pve1, nas]}\n"
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	l.apply(renamed, Options{Nodes: []string{"pve1"}})
	_, p := l.plan(labNet, Options{})
	if len(p.Problems) > 0 || said(p.Warnings, markerWarning) || len(p.Removals) != 1 || p.Removals[0].Node != "pve1" || p.Removals[0].Iface != "wglab" || !p.Removals[0].Renamed {
		t.Fatalf("plan after renaming back:\n%s", render(p))
	}
	if m := members(p, "lab"); m["pve1"].Action != Create || m["nas"].Action == Create || slices.Contains(m["nas"].Reasons, "take over a config this inventory has no record of") {
		t.Errorf("plan after renaming back:\n%s", render(p))
	}
	l.apply(labNet, Options{})
	if _, p := l.plan(labNet, Options{}); !p.Empty() || len(p.Problems) > 0 || len(p.Warnings) > 0 {
		t.Errorf("not converged:\n%s", render(p))
	}
}

// TestRenameOntoAnotherInventorysName: the second inventory has a network
// lab too, as wglab on nas. The first one renames its lab to wglab, pve1
// first. Its state file then records lab as wglab, with nas as a member,
// while nas still has the first inventory's wg-lab. The wglab.conf on nas
// has the name and the marker the first inventory would give it, but nas's
// recorded key is in wg-lab's key file, so wglab isn't the first
// inventory's.
func TestRenameOntoAnotherInventorysName(t *testing.T) {
	const renamed = base + "  lab: {iface: wglab, members: [pve1, nas]}\n"
	first := newLab(t, "pve1", "nas", "pi")
	first.apply(labNet, Options{})
	second := first.otherInventory()
	theirs := base + "  lab: {iface: wglab, members: [nas, pi]}\n"
	second.apply(theirs, Options{})
	first.apply(renamed, Options{Nodes: []string{"pve1"}})
	clearLog(first, "nas")

	refused(t, first, renamed, Options{}, "nas", "nas: wglab.conf there "+markerWarning+", for a network named lab,", "--adopt")
	_, p := first.plan(renamed, Options{})
	if len(p.Problems) != 1 || len(p.Removals) != 1 || p.Removals[0].Node != "nas" || p.Removals[0].Iface != "wg-lab" || !p.Removals[0].Renamed {
		t.Errorf("the first inventory's plan:\n%s", render(p))
	}
	if rec := p.recorded["nas"]; len(rec) != 1 || rec["wg-lab"] != "lab" {
		t.Errorf("recorded on nas = %v", rec)
	}
	// The second inventory's interface is as it was.
	if _, p := second.plan(theirs, Options{}); !p.Empty() || len(p.Problems) > 0 {
		t.Errorf("the second inventory's plan:\n%s", render(p))
	}
}

// TestFailedWriteLeavesARecordedConfig: pi joins lab with a key file
// already there, so apply makes no key for it and its first step on pi is
// the write. That fails at load, with the config already in place. The
// state file must record pi by then: otherwise the next plan would take
// pi's config for another inventory's and ask for --adopt.
func TestFailedWriteLeavesARecordedConfig(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(labNet, Options{})
	pi := l.fakes["pi"]
	pi.WriteFile("wg-lab.key", "priv00000000000000000000000000000000000042A=\n")
	pi.WriteStub("wg-refuses", "key")
	s, p := l.plan(labThree, Options{})
	if m := members(p, "lab")["pi"]; len(p.Problems) > 0 || m.Action != Create || m.NewKey {
		t.Fatalf("plan:\n%s", render(p))
	}
	if err := s.Apply(ctx, p, func(string, ...any) {}); err == nil || !strings.Contains(err.Error(), "writing wg-lab on pi") {
		t.Fatalf("apply: %v", err)
	}
	if !wgconf.IsManaged([]byte(l.conf("pi", "wg-lab"))) {
		t.Fatalf("the failed write left no config on pi: %v", files(t, pi))
	}
	if sm := l.loadState().Networks["lab"].Members["pi"]; sm == nil || sm.Applied != "" || sm.PubKey == "" {
		t.Errorf("pi in the state file after the failed write: %+v", sm)
	}
	os.Remove(filepath.Join(pi.Stub, "wg-refuses"))
	_, p = l.plan(labThree, Options{})
	if len(p.Problems) > 0 || said(p.Warnings, markerWarning) {
		t.Fatalf("plan after the failed write:\n%s", render(p))
	}
	l.apply(labThree, Options{})
	if _, p := l.plan(labThree, Options{}); !p.Empty() || len(p.Problems) > 0 {
		t.Errorf("not converged:\n%s", render(p))
	}
}

// TestRecordedOn goes through the two rules that make a config with
// wglink's marker this inventory's: the recorded interface name with the
// network's marker, or the network's marker with the member's recorded key.
func TestRecordedOn(t *testing.T) {
	const k1, k2, k9 = "pub000000000000000000000000000000000000001A=", "pub000000000000000000000000000000000000002A=", "pub000000000000000000000000000000000000009A="
	st := state.New()
	st.Net("lab").Iface = "wg-lab"
	st.Net("lab").Member("nas").PubKey = k1
	st.Net("lab").Member("pi") // no key recorded, as after a rebuild that couldn't read one
	st.Net("home").Member("nas").PubKey = k2
	s := &Session{State: st}
	key := func(k string) *node.Iface { return &node.Iface{PubKey: k} }
	for _, c := range []struct {
		name, node string
		managed    map[string]string
		ifaces     map[string]*node.Iface
		want       map[string]string
	}{
		{"the recorded name and the marker", "nas", map[string]string{"wg-lab": "lab"}, nil, map[string]string{"wg-lab": "lab"}},
		{"the recorded name, no key recorded", "pi", map[string]string{"wg-lab": "lab"}, nil, map[string]string{"wg-lab": "lab"}},
		{"the recorded name, another key in the file", "nas", map[string]string{"wg-lab": "lab"}, map[string]*node.Iface{"wg-lab": key(k9)}, map[string]string{"wg-lab": "lab"}},
		{"the recorded name, a marker that can't be read", "nas", map[string]string{"wg-lab": ""}, nil, map[string]string{"wg-lab": "lab"}},
		{"the recorded name, another network's marker", "nas", map[string]string{"wg-lab": "home"}, nil, map[string]string{}},
		{"the name a network gets by default", "nas", map[string]string{"wg-home": "home"}, nil, map[string]string{"wg-home": "home"}},
		{"the recorded name on a node that isn't a member", "pve1", map[string]string{"wg-lab": "lab"}, nil, map[string]string{}},
		{"a network the state file doesn't have", "nas", map[string]string{"wg-x": "x"}, map[string]*node.Iface{"wg-x": key(k1)}, map[string]string{}},
		{"another name, the recorded key", "nas", map[string]string{"wg-old": "lab"}, map[string]*node.Iface{"wg-old": key(k1)}, map[string]string{"wg-old": "lab"}},
		{"another name, another key", "nas", map[string]string{"wg-old": "lab"}, map[string]*node.Iface{"wg-old": key(k9)}, map[string]string{}},
		{"another name, the key recorded for another network", "nas", map[string]string{"wg-old": "lab"}, map[string]*node.Iface{"wg-old": key(k2)}, map[string]string{}},
		{"another name, not asked about", "nas", map[string]string{"wg-old": "lab"}, nil, map[string]string{}},
		{"another name, no key file and no key recorded", "pi", map[string]string{"wg-old": "lab"}, map[string]*node.Iface{"wg-old": key("")}, map[string]string{}},
		{"another name, no key file", "nas", map[string]string{"wg-old": "lab"}, map[string]*node.Iface{"wg-old": key("")}, map[string]string{}},
		{"the key under another name, and the recorded name", "nas", map[string]string{"wg-old": "lab", "wg-lab": "lab"}, map[string]*node.Iface{"wg-old": key(k1)}, map[string]string{"wg-old": "lab"}},
		{"the key under both names", "nas", map[string]string{"wg-old": "lab", "wg-lab": "lab"}, map[string]*node.Iface{"wg-old": key(k1), "wg-lab": key(k1)}, map[string]string{"wg-old": "lab", "wg-lab": "lab"}},
		{"two networks", "nas", map[string]string{"wg-lab": "lab", "wg-home": "home", "wg-x": "x"}, nil, map[string]string{"wg-lab": "lab", "wg-home": "home"}},
	} {
		f := &node.Facts{Managed: c.managed, Ifaces: c.ifaces}
		if got := s.recordedOn(c.node, f); fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%s: recorded on %s = %v, want %v", c.name, c.node, got, c.want)
		}
	}
}

// TestOtherNetworksWithNetScope: with --net, nodes aren't asked about the
// interfaces of the networks left out. Those are still this inventory's,
// by their recorded names: not listed, not in use, and no reason to ask a
// node a second time.
func TestOtherNetworksWithNetScope(t *testing.T) {
	const both = base + "  lab: {members: [pve1, nas]}\n  home: {members: [pve1, pi]}\n"
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(both, Options{})
	s, probes := l.countingSession(both, nil)
	p, err := s.Plan(ctx, Options{Networks: []string{"lab"}})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Empty() || len(p.Problems) > 0 || len(p.Warnings) > 0 {
		t.Errorf("plan --net lab:\n%s", render(p))
	}
	if rec := p.recorded["pve1"]; len(rec) != 2 || rec["wg-lab"] != "lab" || rec["wg-home"] != "home" || !p.own["pve1"]["wg-home"] {
		t.Errorf("recorded on pve1 = %v, own = %v", rec, p.own["pve1"])
	}
	if got := fmt.Sprint(probes["pve1"].Load(), probes["nas"].Load(), probes["pi"].Load()); got != "1 1 0" {
		t.Errorf("probes of pve1, nas and pi: %s", got)
	}
}

// TestPruneWithNetScope: --prune goes by node, whatever --net says, and the
// network its removal names is the marker's, which can be the name of one
// of this inventory's own networks. Here that network isn't planned, so
// nothing would record pve1 in it again if pruning forgot it.
func TestPruneWithNetScope(t *testing.T) {
	first := newLab(t, "pve1", "nas", "pi")
	first.apply(labNet, Options{})
	second := first.otherInventory()
	const theirs = base + "  lab: {iface: wglab, members: [pve1, pi]}\n  home: {members: [pve1, pi]}\n"
	second.apply(theirs, Options{})
	before := second.loadState()
	opts := Options{Networks: []string{"home"}, Prune: []string{"wg-lab"}}
	_, p := second.plan(theirs, opts)
	if len(p.Problems) > 0 || len(p.Removals) != 1 || p.Removals[0].Iface != "wg-lab" || p.Removals[0].Network != "lab" || !p.Removals[0].Unrecorded {
		t.Fatalf("plan --net home --prune wg-lab:\n%s", render(p))
	}
	second.apply(theirs, opts)
	if got := files(t, first.fakes["pve1"]); !slices.Equal(got, []string{"wg-home.conf", "wg-home.key", "wglab.conf", "wglab.key"}) {
		t.Errorf("files on pve1: %v", got)
	}
	after := second.loadState()
	if a, b := after.Networks["lab"].Members["pve1"], before.Networks["lab"].Members["pve1"]; !sameMember(a, b) || b.PubKey == "" {
		t.Errorf("pve1 in the second inventory's lab: %+v, was %+v", a, b)
	}
}

// TestFormerMemberWithoutItsInterface: pve1 leaves home, and its wg-home is
// already gone, deleted there by hand. The state file forgets pve1 in home
// though pve1 still has another interface of this inventory's.
func TestFormerMemberWithoutItsInterface(t *testing.T) {
	const both = base + "  lab: {members: [pve1, nas]}\n  home: {members: [pve1, pi]}\n"
	const left = base + "  lab: {members: [pve1, nas]}\n  home: {members: [pi]}\n"
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(both, Options{})
	for _, f := range []string{"wg-home.conf", "wg-home.key"} {
		if err := os.Remove(filepath.Join(l.fakes["pve1"].Dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	l.apply(left, Options{})
	if st := l.loadState(); st.Networks["home"].Members["pve1"] != nil || st.Networks["lab"].Members["pve1"] == nil || st.Networks["home"].Members["pi"] == nil {
		t.Errorf("state: home %v, lab %v", st.Networks["home"].MemberNames(), st.Networks["lab"].MemberNames())
	}
}

// TestFormerMemberStaysRecorded: pi leaves lab, and the apply that follows
// is limited to pve1, so pi keeps its interface. Its record must stay in
// the state file until that is removed, since only what the state file
// records is removed.
func TestFormerMemberStaysRecorded(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(labThree, Options{})
	l.apply(labNet, Options{Nodes: []string{"pve1"}})
	if l.loadState().Networks["lab"].Members["pi"] == nil {
		t.Fatal("the state file forgot pi while it still has wg-lab")
	}
	_, p := l.plan(labNet, Options{})
	if len(p.Removals) != 1 || p.Removals[0].Node != "pi" || p.Removals[0].Reason != "no longer a member of lab" || said(p.Warnings, markerWarning) {
		t.Fatalf("plan:\n%s", render(p))
	}
	l.apply(labNet, Options{})
	if got := files(t, l.fakes["pi"]); len(got) > 0 || l.loadState().Networks["lab"].Members["pi"] != nil {
		t.Errorf("after the removal: files on pi %v, state %+v", got, l.loadState().Networks["lab"].Members["pi"])
	}
}

// TestOtherInventorysAddressesAreInUse: what another inventory set up on a
// shared node holds its subnet and its port there like anything else.
// Before, every config with wglink's marker was left out of that, so the
// second inventory picked the first one's subnet and port for itself.
func TestOtherInventorysAddressesAreInUse(t *testing.T) {
	first := newLab(t, "pve1", "nas", "pi")
	first.apply(labNet, Options{})
	second := first.otherInventory()
	// What a real pve1 reports while wg-lab runs.
	onPve1 := func() {
		first.fakes["pve1"].WriteStub("addr", "7: wg-lab    inet 10.99.0.1/24 scope global wg-lab\n")
		first.fakes["pve1"].WriteStub("route4", "10.99.0.0/24 dev wg-lab proto kernel scope link src 10.99.0.1\n")
	}
	onPve1()
	_, p := second.plan(homeNet, Options{})
	if len(p.Problems) > 0 || len(p.Networks) != 1 || p.Networks[0].Subnet.String() != "10.99.1.0/24" {
		t.Fatalf("the second inventory's plan, want home at 10.99.1.0/24:\n%s", render(p))
	}
	if own := p.own["pve1"]; !own["wg-home"] || own["wg-lab"] || len(own) != 1 {
		t.Errorf("the second inventory's own on pve1 = %v", own)
	}
	// The first inventory's own interface doesn't stand in its own way.
	if _, p := first.plan(labNet, Options{}); !p.Empty() || len(p.Problems) > 0 {
		t.Errorf("the first inventory's plan:\n%s", render(p))
	}

	// An inventory that already picked the same subnet, as wglink did
	// before, now hears about it.
	first.fakes["pve1"].WriteStub("addr", "")
	first.fakes["pve1"].WriteStub("route4", "")
	third := first.otherInventory()
	third.apply(homeNet, Options{})
	onPve1()
	_, p = third.plan(homeNet, Options{})
	if !said(p.Problems, "network home: subnet 10.99.0.0/24 overlaps 10.99.0.0/24 (address on wg-lab) on pve1") {
		t.Errorf("the third inventory's plan:\n%s", render(p))
	}

	// Ports go by the same rule.
	f := &node.Facts{
		UDPPorts: []uint16{53, 51820, 51821, 51822},
		WGPorts:  map[string]uint16{"wg-lab": 51820, "wg-home": 51821, "wg-old": 51822},
		Managed:  map[string]string{"wg-lab": "lab", "wg-home": "home", "wg-old": "old"},
	}
	f.WGPortsKnown = true
	if _, ports := used(f, map[string]bool{"wg-home": true}); fmt.Sprint(ports) != "[53 51820 51822]" {
		t.Errorf("ports in use = %v", ports)
	}
}

// TestRemovedNetworkIsStillRemoved: what the state file records is removed
// as before when its network leaves wglink.yaml, and doesn't count as in
// use meanwhile.
func TestRemovedNetworkIsStillRemoved(t *testing.T) {
	const both = base + "  lab: {members: [pve1, nas]}\n  home: {members: [pve1, pi]}\n"
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(both, Options{})
	_, p := l.plan(labNet, Options{})
	if len(p.Problems) > 0 || len(p.Removals) != 2 || said(p.Warnings, markerWarning) {
		t.Fatalf("plan:\n%s", render(p))
	}
	for i, nodeName := range []string{"pi", "pve1"} {
		if r := *p.Removals[i]; r != (Removal{Node: nodeName, Network: "home", Iface: "wg-home", Reason: "network removed from wglink.yaml"}) {
			t.Errorf("removal = %+v", r)
		}
	}
	if own := p.own["pve1"]; !own["wg-home"] || !own["wg-lab"] {
		t.Errorf("own on pve1 = %v", own)
	}
	l.apply(labNet, Options{})
	if st := l.loadState(); st.Networks["home"] != nil {
		t.Errorf("home is still in the state file: %+v", st.Networks["home"])
	}
	if got := files(t, l.fakes["pi"]); len(got) > 0 {
		t.Errorf("files on pi: %v", got)
	}
}
