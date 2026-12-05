package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/state"
)

// CF-08: "state rebuild" made a new state file from whatever the nodes
// said at that moment. A member whose node couldn't be reached was taken
// from its peers' configs, or dropped; a network none of whose members
// answered was deleted; the first config read decided the subnet and port
// for all; the first peer in name order decided a member's address. Now
// rebuild merges: what it can't read from a member's own config stays as
// the state file has it, and what the state file doesn't have either is
// taken from peers only as far as they agree.

const noRoute = "ssh: connect to host port 22: No route to host"

// reachable undoes Fake.Fail.
func (l *lab) reachable(nodeName string) {
	os.Remove(filepath.Join(l.fakes[nodeName].Stub, "unreachable"))
}

// rebuilt finds a member in what rebuild returned.
func rebuilt(t testing.TB, r *Rebuilt, name string) RebuiltMember {
	t.Helper()
	for _, m := range r.Members {
		if m.Node == name {
			return m
		}
	}
	t.Fatalf("rebuild returned nothing for %s: %+v", name, r.Members)
	return RebuiltMember{}
}

// saysAll is a rebuilt network's notes and problems, one per line.
func saysAll(r *Rebuilt) string {
	return strings.Join(append(prefixed("note: ", r.Notes), prefixed("problem: ", r.Problems)...), "\n")
}

// editPeer changes, in owner's config, the key and the address it gives
// for peer; "" leaves that one alone.
func (l *lab) editPeer(owner, peer, key, addr string) {
	l.t.Helper()
	conf := l.conf(owner, "wg-lab")
	re := regexp.MustCompile(`(# ` + peer + `\nPublicKey = )(\S+)((?:\n[^\n\[]+)*?\nAllowedIPs = )([0-9.]+)/32`)
	m := re.FindStringSubmatch(conf)
	if m == nil {
		l.t.Fatalf("%s's config doesn't name %s with an address:\n%s", owner, peer, l.public(owner))
	}
	if key == "" {
		key = m[2]
	}
	if addr == "" {
		addr = m[4]
	}
	l.fakes[owner].WriteFile("wg-lab.conf", strings.Replace(conf, m[0], m[1]+key+m[3]+addr+"/32", 1))
}

// TestRebuildKeepsRecords (owner decision 5b, with the record there): a
// member rebuild can't read keeps what the state file records for it,
// whatever its peers' configs say, and rebuild says where they differ.
// Before, nas here got the key and the address its peers agreed on, and
// lost the hash of its config.
func TestRebuildKeepsRecords(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(lab3, Options{})
	before := l.loadState().Networks["lab"]
	nasIP := before.Members["nas"].IP.String()

	l.fakes["nas"].Fail(noRoute)
	for _, n := range []string{"pi", "pve1"} {
		l.editPeer(n, "nas", freshKey, "10.99.0.77")
	}
	got, err := l.session(lab3).Rebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	nas := rebuilt(t, got[0], "nas")
	if nas.From != "the state file (unreachable)" || nas.Addr.String() != nasIP || nas.KeyFromPeers {
		t.Errorf("nas = %+v, want it from the state file with %s", nas, nasIP)
	}
	for _, want := range []string{
		"note: nas: the state file has " + nasIP + " for it, its peers' configs have 10.99.0.77; rebuild kept the state file's. If the state file is the one that is out of date, move it aside and run \"wglink state rebuild\" again",
		"note: nas: the state file has the key " + shortKey(before.Members["nas"].PubKey) + " for it, its peers' configs have " + shortKey(freshKey) + "; rebuild kept the state file's.",
	} {
		if !strings.Contains(saysAll(got[0]), want) {
			t.Errorf("rebuild says:\n%s\nwant %q", saysAll(got[0]), want)
		}
	}
	if after := l.loadState().Networks["lab"]; !sameMember(before.Members["nas"], after.Members["nas"]) {
		t.Errorf("nas's record is now %+v, was %+v", after.Members["nas"], before.Members["nas"])
	}

	// A member whose node answers and has no config for the network keeps
	// its record too: plan sets it up again by it.
	l.reachable("nas")
	os.Remove(filepath.Join(l.fakes["nas"].Dir, "wg-lab.conf"))
	l.fakes["nas"].SetDown("wg-lab")
	got, err = l.session(lab3).Rebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if nas := rebuilt(t, got[0], "nas"); nas.From != "the state file (it has no wg-lab)" || nas.Addr.String() != nasIP {
		t.Errorf("nas = %+v, want it from the state file with %s", nas, nasIP)
	}
	if after := l.loadState().Networks["lab"]; !sameMember(before.Members["nas"], after.Members["nas"]) {
		t.Errorf("nas's record is now %+v, was %+v", after.Members["nas"], before.Members["nas"])
	}
}

// TestRebuildKeepsANetworkNobodyAnswersFor: a network whose members all
// can't be reached keeps its record, to the byte. Before, rebuild deleted
// it from the state file, and the next apply treated the members'
// interfaces as another inventory's.
func TestRebuildKeepsANetworkNobodyAnswersFor(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	yaml := lab3 + "  home: {members: [nas, pi], subnet: 10.50.0.0/24, port: 51900}\n"
	l.apply(yaml, Options{})
	path := filepath.Join(l.dir, state.FileName)
	before, _ := os.ReadFile(path)
	for _, f := range l.fakes {
		f.Fail(noRoute)
	}
	for _, nets := range [][]string{nil, {"home"}} {
		got, err := l.session(yaml).Rebuild(ctx, nets)
		if err != nil {
			t.Fatal(err)
		}
		if after, _ := os.ReadFile(path); string(after) != string(before) {
			t.Fatalf("rebuild %v with no node reachable left the state file as:\n%s\nwas:\n%s", nets, after, before)
		}
		for _, r := range got {
			if !r.Subnet.IsValid() || r.Port == 0 {
				t.Errorf("rebuild %v reports no subnet or port for %s: %+v", nets, r.Name, r)
			}
			for _, m := range r.Members {
				if m.From != "the state file (unreachable)" || !m.Addr.IsValid() {
					t.Errorf("%s, %s = %+v", r.Name, m.Node, m)
				}
			}
		}
	}
	// One of home's two members answers: the other keeps its record.
	l.reachable("pi")
	got, err := l.session(yaml).Rebuild(ctx, []string{"home"})
	if err != nil {
		t.Fatal(err)
	}
	if nas, pi := rebuilt(t, got[0], "nas"), rebuilt(t, got[0], "pi"); nas.From != "the state file (unreachable)" || pi.From != "its config" {
		t.Errorf("nas = %+v, pi = %+v", nas, pi)
	}
	if after, _ := os.ReadFile(path); !sameJSON(t, after, before) {
		t.Errorf("rebuild with one node reachable left the state file as:\n%s\nwas:\n%s", after, before)
	}
}

// TestRebuildKeepsFormerMembers: a rebuild puts together the networks it
// is asked for, as wglink.yaml has them now, and leaves alone what else the
// state file records: other networks, networks that are no longer in
// wglink.yaml, and members that are no longer in a network. Apply removes
// their interfaces by those records. Before, rebuild dropped a former
// member's record, and with it wglink's claim to the interface.
func TestRebuildKeepsFormerMembers(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	yaml := lab3 + "  home: {members: [nas, pi], subnet: 10.50.0.0/24, port: 51900}\n  gone: {members: [pve1, pi], subnet: 10.60.0.0/24, port: 51901}\n"
	l.apply(yaml, Options{})
	before := l.loadState()

	// pi leaves lab and the network "gone" is deleted, in wglink.yaml only.
	now := base + "  lab: {members: [pve1, nas]}\n  home: {members: [nas, pi], subnet: 10.50.0.0/24, port: 51900}\n"
	got, err := l.session(now).Rebuild(ctx, []string{"lab"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got[0].Members) != 2 {
		t.Errorf("rebuild reports %+v", got)
	}
	after := l.loadState()
	if !sameMember(before.Networks["lab"].Members["pi"], after.Networks["lab"].Members["pi"]) {
		t.Errorf("pi's record in lab is now %+v, was %+v", after.Networks["lab"].Members["pi"], before.Networks["lab"].Members["pi"])
	}
	for _, name := range []string{"home", "gone"} {
		for member, m := range before.Networks[name].Members {
			if after.Networks[name] == nil || !sameMember(m, after.Networks[name].Members[member]) {
				t.Errorf("network %s, which rebuild wasn't asked for: %s's record changed or went", name, member)
			}
		}
	}
	// Apply still removes what left.
	_, p := l.plan(now, Options{})
	var removed []string
	for _, r := range p.Removals {
		removed = append(removed, r.Node+" "+r.Iface+": "+r.Reason)
	}
	sort.Strings(removed)
	if want := []string{"pi wg-gone: network removed from wglink.yaml", "pi wg-lab: no longer a member of lab", "pve1 wg-gone: network removed from wglink.yaml"}; !slices.Equal(removed, want) {
		t.Errorf("plan after rebuild removes %q, want %q:\n%s", removed, want, render(p))
	}
}

// TestRebuildPeersDisagreeAboutAnAddress: a member the state file doesn't
// know gets an address from its peers' configs only if every peer that
// gives it one gives the same, as for its key. Before, the first peer in
// name order decided: here pi, whose config was edited.
func TestRebuildPeersDisagreeAboutAnAddress(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(lab3, Options{})
	keys := stateKeys(t, l.dir)["lab"]
	nasIP := l.loadState().Networks["lab"].Members["nas"].IP.String()
	l.fakes["nas"].Fail(noRoute)
	l.editPeer("pi", "nas", "", "10.99.0.77")
	os.Remove(filepath.Join(l.dir, state.FileName))

	got, err := l.session(lab3).Rebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if nas := rebuilt(t, got[0], "nas"); nas.From != "not found (unreachable)" || nas.Addr.IsValid() || nas.KeyFromPeers {
		t.Errorf("nas = %+v, want nothing recorded", nas)
	}
	want := "problem: nas: its peers' configs disagree about its address (pi gives 10.99.0.77, pve1 gives " + nasIP + "), so rebuild recorded nothing for it"
	if !strings.Contains(saysAll(got[0]), want) {
		t.Errorf("rebuild says:\n%s\nwant %q", saysAll(got[0]), want)
	}
	if m := l.loadState().Networks["lab"].Members["nas"]; m != nil {
		t.Errorf("rebuild recorded %+v for nas", m)
	}

	// They agree again: address and key are taken, and the output says
	// from whom.
	l.editPeer("pve1", "nas", "", "10.99.0.77")
	os.Remove(filepath.Join(l.dir, state.FileName))
	got, err = l.session(lab3).Rebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if nas := rebuilt(t, got[0], "nas"); nas.From != "its peers' configs, key too (unreachable)" || nas.Addr.String() != "10.99.0.77" || !nas.KeyFromPeers {
		t.Errorf("nas = %+v", nas)
	}
	if m := l.loadState().Networks["lab"].Members["nas"]; m == nil || m.IP.String() != "10.99.0.77" || m.PubKey != keys["nas"] {
		t.Errorf("rebuild recorded %+v for nas", m)
	}
}

// TestRebuildOnePeerAlone: when one peer's config is all rebuild has for a
// member, that is no agreement, and the output names the peer whose word
// it is. Before it said "its peers' configs".
func TestRebuildOnePeerAlone(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(lab3, Options{})
	keys := stateKeys(t, l.dir)["lab"]
	l.fakes["nas"].Fail(noRoute)
	// pi can't be read either, so only pve1's config names nas.
	l.fakes["pi"].Fail(noRoute)
	os.Remove(filepath.Join(l.dir, state.FileName))
	got, err := l.session(lab3).Rebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"nas", "pi"} {
		if m := rebuilt(t, got[0], name); m.From != "pve1's config alone, key too (unreachable)" || !m.KeyFromPeers || !m.Addr.IsValid() {
			t.Errorf("%s = %+v", name, m)
		}
	}
	if got := stateKeys(t, l.dir)["lab"]["nas"]; got != keys["nas"] {
		t.Errorf("nas's key = %q, want %q", got, keys["nas"])
	}
}

// TestRebuildSubnetIsNotTheFirstConfigs: the network's subnet and port are
// what its members' configs agree on. Where they don't, the state file's
// value decides, then the one wglink.yaml pins, then the one most configs
// have; if none of these settles it, the network's record stays as it was
// and rebuild says how to settle it. Before, the first member with a
// usable config decided, so one edited config (pve1's here, first in
// member order) renumbered the others at the next apply.
func TestRebuildSubnetIsNotTheFirstConfigs(t *testing.T) {
	const two, three = "pve1, nas", "pve1, nas, pi"
	for _, c := range []struct {
		name      string
		members   string
		pin       string // settings for the network in wglink.yaml
		edit      map[string]string
		stateFile bool
		subnet    string // "" if rebuild records nothing
		port      uint16
		says      []string
	}{
		{name: "most configs", members: three, edit: map[string]string{"pve1": "Address = 10.98.0.1/24"}, subnet: "10.99.0.0/24", port: 51820,
			says: []string{
				`note: pve1 has 10.98.0.0/24 udp/51820, unlike the network's 10.99.0.0/24 udp/51820; plan will change it. If that config is another inventory's network of the same name, give this one another interface name first ("wglink net set lab --iface NAME")`,
				"note: pve1's address 10.98.0.1 is outside subnet 10.99.0.0/24; rebuild recorded 10.99.0.1 for it, from its peers' configs",
			}},
		{name: "most configs, port", members: three, edit: map[string]string{"pve1": "ListenPort = 51999"}, subnet: "10.99.0.0/24", port: 51820,
			says: []string{"note: pve1 has 10.99.0.0/24 udp/51999, unlike the network's 10.99.0.0/24 udp/51820; plan will change it."}},
		{name: "a tie", members: two, edit: map[string]string{"pve1": "Address = 10.98.0.1/24"},
			says: []string{`problem: the members' configs disagree about the subnet (nas has 10.99.0.0/24, pve1 has 10.98.0.0/24), and neither the state file nor wglink.yaml says which is the network's, so rebuild left the network's record as it was; pin the right one in wglink.yaml ("wglink net set lab --subnet SUBNET") and run "wglink state rebuild" again`}},
		{name: "a tie, port", members: two, edit: map[string]string{"pve1": "ListenPort = 51999"},
			says: []string{`problem: the members' configs disagree about the port (nas has 51820, pve1 has 51999), and neither the state file nor wglink.yaml says which is the network's, so rebuild left the network's record as it was; pin the right one in wglink.yaml ("wglink net set lab --port PORT")`}},
		{name: "the state file's", members: two, edit: map[string]string{"pve1": "Address = 10.98.0.1/24"}, stateFile: true, subnet: "10.99.0.0/24", port: 51820,
			says: []string{"note: pve1 has 10.98.0.0/24 udp/51820, unlike the network's 10.99.0.0/24 udp/51820", "note: pve1's address 10.98.0.1 is outside subnet 10.99.0.0/24; rebuild recorded 10.99.0.1 for it, from the state file"}},
		{name: "the state file's port", members: two, edit: map[string]string{"pve1": "ListenPort = 51999"}, stateFile: true, subnet: "10.99.0.0/24", port: 51820},
		{name: "the state file's against most configs", members: three, edit: map[string]string{"pve1": "Address = 10.98.0.1/24", "nas": "Address = 10.98.0.2/24"}, stateFile: true, subnet: "10.99.0.0/24", port: 51820},
		{name: "wglink.yaml's", members: two, pin: "subnet: 10.99.0.0/24, port: 51820, ", edit: map[string]string{"pve1": "Address = 10.98.0.1/24", "nas": "ListenPort = 51999"}, subnet: "10.99.0.0/24", port: 51820},
		{name: "wglink.yaml's against most configs", members: three, pin: "subnet: 10.99.0.0/24, ", edit: map[string]string{"pve1": "Address = 10.98.0.1/24", "nas": "Address = 10.98.0.2/24"}, subnet: "10.99.0.0/24", port: 51820},
		{name: "all agree against wglink.yaml", members: two, pin: "subnet: 10.77.0.0/24, ", edit: map[string]string{}, subnet: "10.99.0.0/24", port: 51820},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas", "pi")
			applied := base + "  lab: {members: [" + c.members + "]}\n"
			l.apply(applied, Options{})
			before := l.loadState().Networks["lab"]
			for name, line := range c.edit {
				conf := l.conf(name, "wg-lab")
				key := line[:strings.Index(line, " ")]
				edited := regexp.MustCompile(`(?m)^`+key+` = .*$`).ReplaceAllString(conf, line)
				if edited == conf {
					t.Fatalf("no %s line in %s's config:\n%s", key, name, l.public(name))
				}
				l.fakes[name].WriteFile("wg-lab.conf", edited)
			}
			path := filepath.Join(l.dir, state.FileName)
			if !c.stateFile {
				os.Remove(path)
			}
			yaml := base + "  lab: {" + c.pin + "members: [" + c.members + "]}\n"
			got, err := l.session(yaml).Rebuild(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range c.says {
				if !strings.Contains(saysAll(got[0]), want) {
					t.Errorf("rebuild says:\n%s\nwant %q", saysAll(got[0]), want)
				}
			}
			st, err := state.Load(l.dir)
			if err != nil {
				t.Fatalf("rebuild saved a state file that doesn't load: %v", err)
			}
			lab := st.Networks["lab"]
			if c.subnet == "" {
				if lab != nil || got[0].Subnet.IsValid() {
					t.Errorf("rebuild recorded %+v, and reports subnet %s", lab, got[0].Subnet)
				}
				return
			}
			if lab == nil || lab.Subnet.String() != c.subnet || lab.Port != c.port || got[0].Subnet.String() != c.subnet || got[0].Port != c.port {
				t.Fatalf("rebuild recorded %+v and reports %s udp/%d, want %s udp/%d", lab, got[0].Subnet, got[0].Port, c.subnet, c.port)
			}
			// Nobody is renumbered: every member has the address it had.
			for name, m := range before.Members {
				if got := lab.Members[name]; got == nil || got.IP != m.IP {
					t.Errorf("%s's record is %+v, want the address %s", name, got, m.IP)
				}
			}
			_, p := l.plan(yaml, Options{})
			if strings.Contains(c.pin, "10.77.") {
				// What the nodes have is recorded, and plan then moves
				// the network to the subnet wglink.yaml asks for.
				if p.Networks[0].Subnet.String() != "10.77.0.0/24" {
					t.Errorf("plan after rebuild:\n%s", render(p))
				}
				return
			}
			for name, m := range members(p, "lab") {
				if _, edited := c.edit[name]; (m.Action == Keep) == edited || m.Addr != before.Members[name].IP {
					t.Errorf("plan after rebuild: %s %v at %s (edited: %v, address before: %s)\n%s", name, m.Action, m.Addr, edited, before.Members[name].IP, render(p))
				}
			}
		})
	}
}

// TestRebuildRecordOutsideTheSubnet: a record that is kept still has to
// fit the network rebuild found. An address the state file has for an
// unreachable member that isn't in the subnet every config agrees on is
// replaced by the one the member's peers agree on.
func TestRebuildRecordOutsideTheSubnet(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(lab3, Options{})
	before := l.loadState().Networks["lab"]
	// An old state file: the network was renumbered since.
	path := filepath.Join(l.dir, state.FileName)
	data, _ := os.ReadFile(path)
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(string(data), "10.99.0.", "10.50.0.")), 0o644); err != nil {
		t.Fatal(err)
	}
	l.fakes["nas"].Fail(noRoute)
	got, err := l.session(lab3).Rebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "note: nas: the state file has 10.50.0.2 for it, which isn't an address in 10.99.0.0/24; rebuild recorded " + before.Members["nas"].IP.String() + " for it, from its peers' configs"
	if !strings.Contains(saysAll(got[0]), want) {
		t.Errorf("rebuild says:\n%s\nwant %q", saysAll(got[0]), want)
	}
	if after := l.loadState().Networks["lab"]; after.Subnet != before.Subnet || !sameMember(before.Members["nas"], after.Members["nas"]) {
		t.Errorf("after rebuild: subnet %s, nas %+v; want %s and %+v", after.Subnet, after.Members["nas"], before.Subnet, before.Members["nas"])
	}
}

// TestRebuildAfterANameWglinkCantUse: an older wglink could record an
// interface name that starts with "-", which this one passes to no tool.
// Plan stops while the state file names it, and the README's way on is to
// remove that interface by hand and rebuild the network. Rebuild keeps the
// network's record, as for any network none of whose members has a config,
// but with the name wglink.yaml gives, so that plan can go on, and the
// members keep their addresses. (Before, rebuild forgot the network here,
// which unblocked plan too.)
func TestRebuildAfterANameWglinkCantUse(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	before := l.loadState().Networks["lab"]
	path := filepath.Join(l.dir, state.FileName)
	data, _ := os.ReadFile(path)
	old := strings.Replace(string(data), `"iface": "wg-lab"`, `"iface": "-x"`, 1)
	if old == string(data) {
		t.Fatalf("no iface in the state file:\n%s", data)
	}
	if err := os.WriteFile(path, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	// The interface was removed by hand.
	for _, n := range []string{"pve1", "nas"} {
		for _, ext := range []string{".conf", ".key"} {
			os.Remove(filepath.Join(l.fakes[n].Dir, "wg-lab"+ext))
		}
		l.fakes[n].SetDown("wg-lab")
	}
	if _, p := l.plan(labNet, Options{}); !said(p.Problems, `interface name "-x" starts with "-"`) {
		t.Fatalf("plan with -x in the state file:\n%s", render(p))
	}

	got, err := l.session(labNet).Rebuild(ctx, []string{"lab"})
	if err != nil {
		t.Fatal(err)
	}
	want := "note: the state file has the interface name -x for the network, which wglink passes to no tool, so it can't look for that interface or remove it; rebuild recorded wg-lab, the name wglink.yaml gives."
	if !strings.Contains(saysAll(got[0]), want) {
		t.Errorf("rebuild says:\n%s\nwant %q", saysAll(got[0]), want)
	}
	after := l.loadState().Networks["lab"]
	if after == nil || after.Iface != "wg-lab" || after.Subnet != before.Subnet || after.Port != before.Port {
		t.Fatalf("lab's record after rebuild: %+v", after)
	}
	_, p := l.plan(labNet, Options{})
	if len(p.Problems) > 0 {
		t.Fatalf("plan after rebuild:\n%s", render(p))
	}
	for name, m := range members(p, "lab") {
		if m.Action != Create || m.Addr != before.Members[name].IP {
			t.Errorf("plan after rebuild: %s %v at %s, want it created at %s\n%s", name, m.Action, m.Addr, before.Members[name].IP, render(p))
		}
	}

	// A name wglink can remove is another matter: the rename is apply's
	// to finish, and the record stays to the byte.
	renamed := strings.Replace(string(data), `"iface": "wg-lab"`, `"iface": "wg-old"`, 1)
	os.WriteFile(path, []byte(renamed), 0o644)
	if _, err := l.session(labNet).Rebuild(ctx, []string{"lab"}); err != nil {
		t.Fatal(err)
	}
	if now, _ := os.ReadFile(path); string(now) != renamed {
		t.Errorf("rebuild changed the record of a network whose rename apply hasn't done:\n%s", now)
	}
}

// TestRebuildOneConfigAloneKeepsTheSubnet: with the other members' nodes
// down, one config is all rebuild reads. If it was edited, it alone
// doesn't replace the subnet, port or IPv6 subnet the state file records,
// and rebuild says so and how to settle it the other way. Before, that
// one config decided them, and the next apply renumbered every member.
// In a network of one member, that member's config is the network's word.
func TestRebuildOneConfigAloneKeepsTheSubnet(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	yaml := base + "  lab: {ipv6: auto, members: [pve1, nas, pi]}\n"
	l.apply(yaml, Options{})
	before := l.loadState().Networks["lab"]
	conf := l.conf("pve1", "wg-lab")
	edited := regexp.MustCompile(`(?m)^Address = .*$`).ReplaceAllString(conf, "Address = 10.98.0.1/24, fd98::1/64")
	edited = regexp.MustCompile(`(?m)^ListenPort = .*$`).ReplaceAllString(edited, "ListenPort = 51999")
	l.fakes["pve1"].WriteFile("wg-lab.conf", edited)
	l.fakes["nas"].Fail(noRoute)
	l.fakes["pi"].Fail(noRoute)

	got, err := l.session(yaml).Rebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	pin := `If the state file is the one that is out of date, pin the right one in wglink.yaml ("wglink net set lab %s") and run "wglink state rebuild" again`
	for _, want := range []string{
		"note: the state file has the subnet 10.99.0.0/24; of the configs rebuild read, pve1 has 10.98.0.0/24, and one config alone doesn't outweigh the state file, so rebuild kept 10.99.0.0/24. " + fmt.Sprintf(pin, "--subnet SUBNET"),
		"note: the state file has the port 51820; of the configs rebuild read, pve1 has 51999, and one config alone doesn't outweigh the state file, so rebuild kept 51820. " + fmt.Sprintf(pin, "--port PORT"),
		"note: the state file has the IPv6 subnet " + before.Subnet6.String() + "; of the configs rebuild read, pve1 has fd98::/64, and one config alone doesn't outweigh the state file, so rebuild kept " + before.Subnet6.String() + ". " + fmt.Sprintf(pin, "--ipv6=SUBNET"),
		"note: pve1's address 10.98.0.1 is outside subnet 10.99.0.0/24; rebuild recorded " + before.Members["pve1"].IP.String() + " for it, from the state file",
	} {
		if !strings.Contains(saysAll(got[0]), want) {
			t.Errorf("rebuild says:\n%s\nwant %q", saysAll(got[0]), want)
		}
	}
	after := l.loadState().Networks["lab"]
	if after.Subnet != before.Subnet || after.Port != before.Port || after.Subnet6 != before.Subnet6 {
		t.Fatalf("rebuild recorded %s %s udp/%d, want the state file's %s %s udp/%d", after.Subnet, after.Subnet6, after.Port, before.Subnet, before.Subnet6, before.Port)
	}
	for name, m := range before.Members {
		if got := after.Members[name]; got == nil || got.IP != m.IP {
			t.Errorf("%s's record is %+v, want the address %s", name, got, m.IP)
		}
	}
	// Once the others answer, plan puts pve1 back and leaves them alone.
	l.reachable("nas")
	l.reachable("pi")
	_, p := l.plan(yaml, Options{})
	for name, m := range members(p, "lab") {
		if (m.Action == Keep) == (name == "pve1") || m.Addr != before.Members[name].IP {
			t.Errorf("plan after rebuild: %s %v at %s\n%s", name, m.Action, m.Addr, render(p))
		}
	}

	// Pinned in wglink.yaml, the edited config's subnet is taken.
	pinned := base + "  lab: {ipv6: fd98::/64, subnet: 10.98.0.0/24, port: 51999, members: [pve1, nas, pi]}\n"
	l.fakes["nas"].Fail(noRoute)
	l.fakes["pi"].Fail(noRoute)
	if got, err = l.session(pinned).Rebuild(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if after := l.loadState().Networks["lab"]; after.Subnet.String() != "10.98.0.0/24" || after.Port != 51999 || after.Subnet6.String() != "fd98::/64" || strings.Contains(saysAll(got[0]), "outweigh") {
		t.Errorf("rebuild with the subnet pinned recorded %s %s udp/%d, and says:\n%s", after.Subnet, after.Subnet6, after.Port, saysAll(got[0]))
	}

	// A network of one member: its config is all there is.
	one := base + "  lab: {members: [pve1]}\n"
	m := newLab(t, "pve1")
	m.apply(one, Options{})
	conf = m.conf("pve1", "wg-lab")
	m.fakes["pve1"].WriteFile("wg-lab.conf", regexp.MustCompile(`(?m)^Address = .*$`).ReplaceAllString(conf, "Address = 10.98.0.1/24"))
	if got, err = m.session(one).Rebuild(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if after := m.loadState().Networks["lab"]; after.Subnet.String() != "10.98.0.0/24" || after.Members["pve1"].IP.String() != "10.98.0.1" || strings.Contains(saysAll(got[0]), "outweigh") {
		t.Errorf("rebuild of a one-member network recorded %+v %+v, and says:\n%s", after, after.Members["pve1"], saysAll(got[0]))
	}
}

// TestRebuildSaysWhatIsNewToTheStateFile (Stage 2 sign-off, owner note C):
// rebuild can't tell this inventory's config from another inventory's for
// a network of the same name. Where the state file records the network
// but not a member that rebuild records from its own config, the member's
// line says so. Without a state file there is nothing to compare with.
func TestRebuildSaysWhatIsNewToTheStateFile(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(lab3, Options{})
	st := l.loadState()
	delete(st.Networks["lab"].Members, "nas")
	if err := st.Save(l.dir); err != nil {
		t.Fatal(err)
	}
	got, err := l.session(lab3).Rebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"pve1": "its config", "nas": "its config, new to the state file", "pi": "its config"} {
		if m := rebuilt(t, got[0], name); m.From != want {
			t.Errorf("%s = %+v, want From %q", name, m, want)
		}
	}
	os.Remove(filepath.Join(l.dir, state.FileName))
	if got, err = l.session(lab3).Rebuild(ctx, nil); err != nil {
		t.Fatal(err)
	}
	for _, m := range got[0].Members {
		if m.From != "its config" {
			t.Errorf("without a state file: %+v", m)
		}
	}
}
