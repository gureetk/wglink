package engine

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/state"
)

// Tests for CF-09, from the Stage 1 sign-off (required change 1): a subnet
// or prefix change that an apply doesn't carry to every member, because it
// was limited with --node or stopped partway, and an export or a state
// rebuild that ran while wglink.yaml and the state file disagreed on the
// subnet, used to leave a state file wglink wrote itself and Load then
// refused: one with a member address outside the recorded subnet. Each
// must leave a file Load takes.
//
// The five tests are the sign-off's (TestSignoffSubnetChangePartial,
// ...FailsMidway, TestSignoffAutoPrefixChange,
// TestSignoffExportAfterSubnetChange, TestSignoffRebuildAfterSubnetChange),
// renamed. Each also requires that what was saved holds no such address,
// which Load would now drop with a warning (TestLoadDropsStrayAddrs), so
// that they test the saves on their own.

// loadsClean loads the lab's state, failing t if Load refuses it or has to
// drop an address from it.
func loadsClean(t *testing.T, dir, what string) *state.State {
	t.Helper()
	st, err := state.Load(dir)
	if err != nil {
		t.Fatalf("state written by %s does not load: %v", what, err)
	}
	if len(st.Dropped) > 0 {
		t.Fatalf("%s saved addresses the subnet can't hold: %q", what, st.Dropped)
	}
	return st
}

// TestSubnetChangeWithNode: apply --node pve1 after a subnet change
// records the new subnet for the network while nas and pi keep their old
// addresses.
func TestSubnetChangeWithNode(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	y1 := base + "  lab: {subnet: 10.50.0.0/24, members: [pve1, nas, pi]}\n"
	l.apply(y1, Options{})
	y2 := base + "  lab: {subnet: 10.60.0.0/24, members: [pve1, nas, pi]}\n"
	s, p := l.plan(y2, Options{Nodes: []string{"pve1"}})
	t.Logf("plan:\n%s", render(p))
	if len(p.Problems) > 0 {
		t.Fatalf("problems: %v", p.Problems)
	}
	if err := s.Apply(ctx, p, func(string, ...any) {}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	st := loadsClean(t, l.dir, "apply --node")
	pve1 := st.Networks["lab"].Members["pve1"].IP

	// The next full plan gives nas and pi addresses in the new subnet: the
	// ones pve1's config already lists them at, so pve1 stays as it is.
	newSubnet := netip.MustParsePrefix("10.60.0.0/24")
	s, p = l.plan(y2, Options{})
	t.Logf("next plan:\n%s", render(p))
	m := members(p, "lab")
	if !newSubnet.Contains(pve1) || m["pve1"].Addr != pve1 || m["pve1"].Action != Keep {
		t.Errorf("pve1 was given %s; next plan: %s, %v", pve1, m["pve1"].Addr, m["pve1"].Action)
	}
	for _, name := range []string{"nas", "pi"} {
		if !newSubnet.Contains(m[name].Addr) || m[name].Action == Keep {
			t.Errorf("%s: next plan gives %s, %v", name, m[name].Addr, m[name].Action)
		}
		if !strings.Contains(l.conf("pve1", "wg-lab"), "AllowedIPs = "+m[name].Addr.String()+"/32") {
			t.Errorf("pve1's config doesn't list %s at %s:\n%s", name, m[name].Addr, l.conf("pve1", "wg-lab"))
		}
	}
	if len(p.Problems) > 0 || len(p.Warnings) > 0 {
		t.Fatalf("problems %q, warnings %q", p.Problems, p.Warnings)
	}
	if err := s.Apply(ctx, p, func(string, ...any) {}); err != nil {
		t.Fatalf("full apply: %v", err)
	}
	st = loadsClean(t, l.dir, "the full apply")
	for _, name := range []string{"pve1", "nas", "pi"} {
		ip := st.Networks["lab"].Members[name].IP
		if ip != m[name].Addr || !strings.Contains(l.conf(name, "wg-lab"), "Address = "+ip.String()+"/24") {
			t.Errorf("%s: recorded %s, planned %s, config:\n%s", name, ip, m[name].Addr, l.conf(name, "wg-lab"))
		}
	}
	if _, p := l.plan(y2, Options{}); !p.Empty() {
		t.Errorf("a third plan isn't empty:\n%s", render(p))
	}
}

// TestSubnetChangeStopsPartway: the same, with a full apply that fails on
// the second member.
func TestSubnetChangeStopsPartway(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	y1 := base + "  lab: {subnet: 10.50.0.0/24, members: [pve1, nas, pi]}\n"
	l.apply(y1, Options{})
	y2 := base + "  lab: {subnet: 10.60.0.0/24, members: [pve1, nas, pi]}\n"
	s, p := l.plan(y2, Options{})
	if len(p.Problems) > 0 {
		t.Fatalf("problems: %v", p.Problems)
	}
	l.fakes["nas"].Fail("connection lost")
	err := s.Apply(ctx, p, func(string, ...any) {})
	t.Logf("apply error: %v", err)
	loadsClean(t, l.dir, "a failed apply")
}

// TestPrefixChangeWithNode: a shorter prefix with members above the new
// range, then apply --node.
func TestPrefixChangeWithNode(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	y1 := base + "  lab: {subnet: 10.50.0.0/24, members: {pve1: .200, nas: .201, pi: .202}}\n"
	l.apply(y1, Options{})
	y2 := base + "  lab: {subnet: 10.50.0.0/28, members: [pve1, nas, pi]}\n"
	s, p := l.plan(y2, Options{Nodes: []string{"nas"}})
	if len(p.Problems) > 0 {
		t.Fatalf("problems: %v", p.Problems)
	}
	if err := s.Apply(ctx, p, func(string, ...any) {}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	loadsClean(t, l.dir, "apply --node")
}

// saveUnchecked writes st as the state file without state.Save's checks,
// as an earlier wglink, or someone editing the file, could have written it.
func saveUnchecked(t *testing.T, dir string, st *state.State) {
	t.Helper()
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, state.FileName), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// manualLab is base with a manual node, phone.
func manualLab() string {
	const key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	return base[:len(base)-len("networks:\n")] + "  phone: {manual: {pubkey: " + key + "}, endpoint: none}\nnetworks:\n"
}

// TestExportAfterSubnetChange: export of a manual member after the pinned
// subnet changed in wglink.yaml, before apply.
func TestExportAfterSubnetChange(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	nodes := manualLab()
	y1 := nodes + "  lab: {subnet: 10.50.0.0/24, members: [pve1, nas, phone]}\n"
	l.apply(y1, Options{})
	if _, err := l.session(y1).Export(ctx, "lab", "phone", taken); err != nil {
		t.Fatalf("export 1: %v", err)
	}
	y2 := nodes + "  lab: {subnet: 10.60.0.0/24, members: [pve1, nas, phone]}\n"
	if _, err := l.session(y2).Export(ctx, "lab", "phone", taken); err != nil {
		t.Logf("export 2: %v", err)
	}
	loadsClean(t, l.dir, "export")
}

// TestRebuildAfterSubnetChange: state rebuild when wglink.yaml pins
// another subnet than the nodes have, with a manual member.
func TestRebuildAfterSubnetChange(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	nodes := manualLab()
	y1 := nodes + "  lab: {subnet: 10.50.0.0/24, members: [pve1, nas, phone]}\n"
	l.apply(y1, Options{})
	y2 := nodes + "  lab: {subnet: 10.60.0.0/24, members: [pve1, nas, phone]}\n"
	_, err := l.session(y2).Rebuild(ctx, nil)
	t.Logf("rebuild: %v", err)
	loadsClean(t, l.dir, "state rebuild")
}

// TestPlanAfterOlderSubnetChange: a state file an earlier wglink wrote
// after apply --node pve1 with a new subnet: the new subnet, pve1 in it,
// and nas and pi still at their old addresses. Load drops those two
// addresses (the owner's decision B in the Stage 1 sign-off); plan says so,
// naming the network and each member, and gives both addresses in the new
// subnet, the ones pve1's config already has for them.
func TestPlanAfterOlderSubnetChange(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	y1 := base + "  lab: {subnet: 10.50.0.0/24, members: [pve1, nas, pi]}\n"
	l.apply(y1, Options{})
	y2 := base + "  lab: {subnet: 10.60.0.0/24, members: [pve1, nas, pi]}\n"
	l.apply(y2, Options{Nodes: []string{"pve1"}})
	// What the earlier wglink saved, which Save now drops.
	st := loadsClean(t, l.dir, "apply --node")
	st.Networks["lab"].Members["nas"].IP = netip.MustParseAddr("10.50.0.2")
	st.Networks["lab"].Members["pi"].IP = netip.MustParseAddr("10.50.0.3")
	saveUnchecked(t, l.dir, st)

	s, p := l.plan(y2, Options{})
	t.Logf("plan:\n%s", render(p))
	want := []string{
		"network lab, member nas: its recorded address 10.50.0.2 is outside subnet 10.60.0.0/24, so wglink dropped it and gives the member a new one",
		"network lab, member pi: its recorded address 10.50.0.3 is outside subnet 10.60.0.0/24, so wglink dropped it and gives the member a new one",
	}
	if !slices.Equal(p.Warnings, want) || len(p.Problems) > 0 {
		t.Errorf("warnings %q, want %q; problems %q", p.Warnings, want, p.Problems)
	}
	m := members(p, "lab")
	for name, addr := range map[string]string{"pve1": "10.60.0.1", "nas": "10.60.0.2", "pi": "10.60.0.3"} {
		if m[name].Addr.String() != addr {
			t.Errorf("%s: plan gives %s, want %s", name, m[name].Addr, addr)
		}
	}
	if m["pve1"].Action != Keep {
		t.Errorf("pve1: %v", m["pve1"].Action)
	}
	if err := s.Apply(ctx, p, func(string, ...any) {}); err != nil {
		t.Fatal(err)
	}
	loadsClean(t, l.dir, "apply")
	if _, p := l.plan(y2, Options{}); !p.Empty() || len(p.Warnings) > 0 {
		t.Errorf("the plan after apply:\n%s", render(p))
	}
}
