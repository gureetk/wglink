package engine

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/ipam"
	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/state"
)

// CF-20: renaming a network's interface is a removal of the old one on
// every member, then a new interface. An apply that stops after the
// removals must leave each member's recorded address alone, so the next
// one gives every member the address it had.

// renameNodes has a fourth node, ct1, so lab can have a gap at .1 and a
// pinned member beside two automatic ones.
const renameNodes = `version: 1
nodes:
  pve1: {exec: [x], endpoint: 192.168.1.10, service: systemd}
  nas: {exec: [x], endpoint: 192.168.1.20, service: systemd}
  pi: {exec: [x], endpoint: 192.168.1.30, service: none}
  ct1: {exec: [x], endpoint: 192.168.1.40, service: systemd}
networks:
`

const (
	// lab first has pve1, nas and pi at .1, .2 and .3.
	renameFirst = renameNodes + "  lab: {ipv6: auto, psk: true, members: [pve1, nas, pi]}\n"
	// Then pve1 leaves, which leaves .1 free, and ct1 joins pinned at .20.
	renameBefore = renameNodes + "  lab: {ipv6: auto, psk: true, members: {nas: auto, pi: auto, ct1: .20}}\n"
	// The rename.
	renameAfter = renameNodes + "  lab: {iface: wglab, ipv6: auto, psk: true, members: {nas: auto, pi: auto, ct1: .20}}\n"
)

// Script headers, to tell node calls apart.
const (
	keyScript    = "# Creates the interface's private key"
	pskScript    = "# Stores preshared keys for WG_IFACE"
	writeScript  = "# Writes WG_CONFIG with this node's secrets"
	removeScript = "# Stops the interface and deletes the files wglink wrote"
)

// faulty fails the calls whose script has the header fail names, as a
// connection that drops or a command that fails on the node would.
type faulty struct {
	runner.Runner
	fail string
}

func (r faulty) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	if strings.Contains(string(stdin), "\n"+r.fail) {
		return nil, &runner.ExitError{Target: "fake", Code: 255, Stderr: "ssh: connection lost (injected)"}
	}
	return r.Runner.Run(ctx, argv, stdin)
}

// faultySession is session with script calls on node failing.
func (l *lab) faultySession(yaml, nodeName, script string) *Session {
	l.t.Helper()
	s := l.session(yaml)
	s.newRunner = func(n *config.Node) (runner.Runner, error) {
		r := l.fakes[n.Name].Runner()
		if n.Name == nodeName {
			return faulty{r, script}, nil
		}
		return r, nil
	}
	return s
}

// recorded is what the state file holds for lab.
type recordedLab struct {
	iface            string
	subnet, subnet6  netip.Prefix
	port             uint16
	ips              map[string]netip.Addr
	keys, applied    map[string]string
	missing, present []string
}

func (l *lab) recorded() recordedLab {
	l.t.Helper()
	st, err := state.Load(l.dir)
	if err != nil {
		l.t.Fatal(err)
	}
	sn := st.Networks["lab"]
	r := recordedLab{iface: sn.Iface, subnet: sn.Subnet, subnet6: sn.Subnet6, port: sn.Port,
		ips: map[string]netip.Addr{}, keys: map[string]string{}, applied: map[string]string{}}
	for _, name := range []string{"nas", "pi", "ct1"} {
		m := sn.Members[name]
		if m == nil {
			r.missing = append(r.missing, name)
			continue
		}
		r.present = append(r.present, name)
		r.ips[name], r.keys[name], r.applied[name] = m.IP, m.PubKey, m.Applied
	}
	return r
}

// checkAddrs fails unless every member has the address it had before.
func checkAddrs(t *testing.T, when string, before map[string]netip.Addr, got map[string]netip.Addr) {
	t.Helper()
	for _, name := range []string{"nas", "pi", "ct1"} {
		if got[name] != before[name] {
			t.Errorf("%s: %s has %v, had %v", when, name, got[name], before[name])
		}
	}
}

func TestRenameKeepsAddresses(t *testing.T) {
	for _, tc := range []struct {
		name         string
		node, script string // a script call that fails
		unitFails    string // or a node whose unit fails to start
	}{
		{name: "right after the removals", node: "nas", script: keyScript},
		{name: "at the last removal", node: "pi", script: removeScript},
		{name: "at a key after another was made", node: "pi", script: keyScript},
		{name: "storing preshared keys", node: "pi", script: pskScript},
		{name: "writing the first config", node: "nas", script: writeScript},
		{name: "starting the first new interface", unitFails: "nas"},
		{name: "writing the last config", node: "ct1", script: writeScript},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas", "pi", "ct1")
			l.apply(renameFirst, Options{})
			l.apply(renameBefore, Options{})
			before := l.recorded()
			want := map[string]netip.Addr{
				"nas": netip.MustParseAddr("10.99.0.2"),
				"pi":  netip.MustParseAddr("10.99.0.3"),
				"ct1": netip.MustParseAddr("10.99.0.20"),
			}
			checkAddrs(t, "before the rename", want, before.ips)
			if !before.subnet6.IsValid() || before.iface != "wg-lab" {
				t.Fatalf("before the rename: %+v", before)
			}

			// The rename apply fails partway.
			_, p := l.plan(renameAfter, Options{})
			if len(p.Problems) > 0 || len(p.Removals) != 3 || p.Removals[0].Reason != "interface renamed to wglab" {
				t.Fatalf("rename plan:\n%s\nproblems: %v", render(p), p.Problems)
			}
			checkAddrs(t, "the rename plan", want, addrs(p))
			s := l.session(renameAfter)
			if tc.unitFails != "" {
				l.fakes[tc.unitFails].WriteStub("fail", "")
			} else {
				s = l.faultySession(renameAfter, tc.node, tc.script)
			}
			p, err := s.Plan(ctx, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Apply(ctx, p, func(string, ...any) {}); err == nil {
				t.Fatal("the rename apply didn't fail")
			}
			os.Remove(filepath.Join(l.fakes["nas"].Stub, "fail"))

			// Members keep their recorded addresses, but not what belonged
			// to the interface that is gone.
			mid := l.recorded()
			if len(mid.missing) > 0 {
				t.Errorf("after the failure, state lost %v", mid.missing)
			}
			checkAddrs(t, "after the failure", want, mid.ips)
			if mid.subnet != before.subnet || mid.subnet6 != before.subnet6 || mid.port != before.port {
				t.Errorf("after the failure: subnet %s %s port %d, had %s %s %d", mid.subnet, mid.subnet6, mid.port, before.subnet, before.subnet6, before.port)
			}
			for _, name := range mid.present {
				if l.conf(name, "wg-lab") != "" {
					continue // not removed yet
				}
				if mid.keys[name] == before.keys[name] || mid.applied[name] == before.applied[name] {
					t.Errorf("after the failure, state keeps %s's key or config hash for the wg-lab it removed", name)
				}
			}

			// Status doesn't take a new interface for an edited old one.
			for _, m := range l.status(renameAfter, StatusOptions{NoPing: true}).Networks[0].Members {
				if m.Drift {
					t.Errorf("after the failure, status says %s was edited on the node", m.Node)
				}
			}

			// The next plan and apply give every member its address.
			_, p = l.plan(renameAfter, Options{})
			if len(p.Problems) > 0 {
				t.Fatalf("problems: %v", p.Problems)
			}
			checkAddrs(t, "the re-run's plan", want, addrs(p))
			out := render(p)
			for _, bad := range []string{"address", "edited on the node"} {
				if strings.Contains(out, bad) {
					t.Errorf("the re-run's plan says %q:\n%s", bad, out)
				}
			}
			if np := p.Networks[0]; np.Subnet != before.subnet || np.Subnet6 != before.subnet6 || np.Port != before.port {
				t.Errorf("the re-run's plan: %s %s %d", np.Subnet, np.Subnet6, np.Port)
			}
			l.apply(renameAfter, Options{})
			after := l.recorded()
			checkAddrs(t, "after the re-run", want, after.ips)
			if after.iface != "wglab" || after.subnet != before.subnet || after.subnet6 != before.subnet6 || after.port != before.port {
				t.Errorf("after the re-run: %+v", after)
			}
			for name, ip := range want {
				if l.conf(name, "wg-lab") != "" {
					t.Errorf("%s still has wg-lab", name)
				}
				ip6, _ := ipam.Addr6(before.subnet, before.subnet6, ip)
				addr := "Address = " + ip.String() + "/24, " + ip6.String() + "/64\n"
				if c := l.conf(name, "wglab"); !strings.Contains(c, addr) {
					t.Errorf("%s's wglab lacks %q:\n%s", name, addr, c)
				}
			}
			if _, p := l.plan(renameAfter, Options{}); !p.Empty() {
				t.Errorf("not converged:\n%s", render(p))
			}
		})
	}
}

// After an interrupted rename, a member that can't be reached keeps its
// address, and its peers don't get the key of the interface it no longer has.
func TestRenameThenUnreachable(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi", "ct1")
	l.apply(renameFirst, Options{})
	l.apply(renameBefore, Options{})
	before := l.recorded()

	s := l.faultySession(renameAfter, "nas", keyScript)
	p, err := s.Plan(ctx, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Apply(ctx, p, func(string, ...any) {}); err == nil {
		t.Fatal("the rename apply didn't fail")
	}

	l.fakes["nas"].Fail("ssh: connect to host nas port 22: No route to host")
	others := Options{Nodes: []string{"pi", "ct1"}}
	_, p = l.plan(renameAfter, others)
	m := members(p, "lab")
	if m["nas"].Action != Skip || m["nas"].Addr != before.ips["nas"] {
		t.Errorf("nas = %+v, want skipped at %s", m["nas"], before.ips["nas"])
	}
	if k := p.keys["lab"]["nas"]; k != "" {
		t.Errorf("plan uses %s as nas's key, from the interface it removed", k)
	}
	if !strings.Contains(strings.Join(p.Warnings, "\n"), "network lab: nas has no key yet, so its peers leave it out until it is applied too") {
		t.Errorf("warnings: %v", p.Warnings)
	}
	l.apply(renameAfter, others)
	for _, name := range []string{"pi", "ct1"} {
		if c := l.conf(name, "wglab"); strings.Contains(c, before.keys["nas"]) || strings.Contains(c, "# nas") {
			t.Errorf("%s lists nas while nas has no interface:\n%s", name, c)
		}
	}
	if got := l.recorded(); got.ips["nas"] != before.ips["nas"] {
		t.Errorf("nas has %s, had %s", got.ips["nas"], before.ips["nas"])
	}

	os.Remove(filepath.Join(l.fakes["nas"].Stub, "unreachable"))
	l.apply(renameAfter, Options{})
	after := l.recorded()
	checkAddrs(t, "after nas is back", before.ips, after.ips)
	if c := l.conf("pi", "wglab"); !strings.Contains(c, "PublicKey = "+after.keys["nas"]) || after.keys["nas"] == before.keys["nas"] {
		t.Errorf("pi doesn't list nas's new key %s:\n%s", after.keys["nas"], c)
	}
	if _, p := l.plan(renameAfter, Options{}); !p.Empty() {
		t.Errorf("not converged:\n%s", render(p))
	}
}

// Members that leave a network still give up their addresses: only a
// rename keeps them.
func TestLeavingStillFreesTheAddress(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi", "ct1")
	l.apply(renameFirst, Options{})
	s := l.faultySession(renameNodes+"  lab: {ipv6: auto, psk: true, members: [nas, pi]}\n", "nas", writeScript)
	p, err := s.Plan(ctx, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Removals) != 1 || p.Removals[0].Node != "pve1" || p.Removals[0].Reason != "no longer a member of lab" {
		t.Fatalf("removals: %+v", p.Removals)
	}
	if err := s.Apply(ctx, p, func(string, ...any) {}); err == nil {
		t.Fatal("apply didn't fail")
	}
	st, _ := state.Load(l.dir)
	if _, ok := st.Networks["lab"].Members["pve1"]; ok {
		t.Error("state still lists pve1, which left lab")
	}
}

// addrs is each member's planned address in lab.
func addrs(p *Plan) map[string]netip.Addr {
	out := map[string]netip.Addr{}
	for name, m := range members(p, "lab") {
		out[name] = m.Addr
	}
	return out
}

// A manual node keeps its address through a rename, and plan asks for a
// new export, because its peers get new keys.
func TestRenameWithManualNode(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	keyed := withPhone(phoneKey, "pve1, nas, phone")
	l.apply(keyed, Options{})
	if _, err := l.session(keyed).Export(ctx, "lab", "phone", taken); err != nil {
		t.Fatal(err)
	}
	l.apply(keyed, Options{})
	if _, p := l.plan(keyed, Options{}); !p.Empty() || p.Exports() != 0 {
		t.Fatalf("not converged:\n%s", render(p))
	}

	renamed := strings.Replace(keyed, "lab: {", "lab: {iface: wglab, ", 1)
	_, p := l.plan(renamed, Options{})
	phone := members(p, "lab")["phone"]
	if phone.Action != Export || !strings.Contains(strings.Join(phone.Reasons, ","), `its config changed: run "wglink export lab phone"`) || phone.Addr.String() != "10.99.0.3" {
		t.Errorf("phone = %+v\n%s", phone, render(p))
	}
	l.apply(renamed, Options{})
	ex, err := l.session(renamed).Export(ctx, "lab", "phone", taken)
	if err != nil {
		t.Fatal(err)
	}
	conf := string(ex.Config)
	if !strings.Contains(conf, "Address = 10.99.0.3/24\n") || !strings.Contains(conf, "PublicKey = "+l.recordedKey("nas")) {
		t.Errorf("export after the rename:\n%s", conf)
	}
	if _, p := l.plan(renamed, Options{}); !p.Empty() || p.Exports() != 0 {
		t.Errorf("not converged:\n%s", render(p))
	}
}

// recordedKey is the public key the state file records for a member of lab.
func (l *lab) recordedKey(name string) string {
	l.t.Helper()
	st, err := state.Load(l.dir)
	if err != nil {
		l.t.Fatal(err)
	}
	return st.Networks["lab"].Members[name].PubKey
}

// A member that joins in the apply that renames gets its address only when
// its config is written. If that apply stops after the removals, the next
// plan gives it the same address again, since the others kept theirs: the
// plan's addresses needn't be recorded before nodes are touched.
func TestRenameWithNewMember(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi", "ct1")
	l.apply(renameFirst, Options{})
	l.apply(renameBefore, Options{})
	// pve1 comes last, so it takes the gap at .1 only if the others keep
	// their addresses.
	joined := strings.Replace(renameAfter, "ct1: .20}", "ct1: .20, pve1: auto}", 1)

	_, p := l.plan(joined, Options{})
	want := map[string]netip.Addr{
		"pve1": netip.MustParseAddr("10.99.0.1"),
		"nas":  netip.MustParseAddr("10.99.0.2"),
		"pi":   netip.MustParseAddr("10.99.0.3"),
		"ct1":  netip.MustParseAddr("10.99.0.20"),
	}
	check := func(when string, got map[string]netip.Addr) {
		t.Helper()
		for name, ip := range want {
			if got[name] != ip {
				t.Errorf("%s: %s has %v, want %s", when, name, got[name], ip)
			}
		}
	}
	check("the plan", addrs(p))

	s := l.faultySession(joined, "nas", keyScript)
	if p, err := s.Plan(ctx, Options{}); err != nil {
		t.Fatal(err)
	} else if err := s.Apply(ctx, p, func(string, ...any) {}); err == nil {
		t.Fatal("the rename apply didn't fail")
	}
	_, p = l.plan(joined, Options{})
	check("the re-run's plan", addrs(p))
	l.apply(joined, Options{})
	st, _ := state.Load(l.dir)
	got := map[string]netip.Addr{}
	for name, m := range st.Networks["lab"].Members {
		got[name] = m.IP
	}
	check("after the re-run", got)
}
