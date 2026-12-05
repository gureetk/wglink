package engine

import (
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/state"
)

// TestRebuildIPv6First (CF-09): rebuild used to record the first Address of
// a member's config as the network's IPv4 subnet, whatever its family. A
// hand edit (or a hostile node) that put the IPv6 address first saved an
// IPv6 subnet there, and with no pinned subnet every later plan panicked in
// the allocator. Rebuild takes each address by family.
func TestRebuildIPv6First(t *testing.T) {
	yaml := base + "  lab: {ipv6: auto, members: [pve1, nas, pi]}\n"
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(yaml, Options{})
	want, err := state.Load(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	conf := l.conf("pve1", "wg-lab")
	edited := regexp.MustCompile(`(?m)^Address = (\S+), (\S+)$`).ReplaceAllString(conf, "Address = $2, $1")
	if edited == conf {
		t.Fatalf("no Address line with two addresses:\n%s", l.public("pve1"))
	}
	l.fakes["pve1"].WriteFile("wg-lab.conf", edited)
	os.Remove(filepath.Join(l.dir, state.FileName))
	got, err := l.session(yaml).Rebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := state.Load(l.dir)
	if err != nil {
		t.Fatalf("rebuild saved a state file that doesn't load: %v", err)
	}
	lab, wantLab := st.Networks["lab"], want.Networks["lab"]
	if lab == nil || lab.Subnet != wantLab.Subnet || lab.Subnet6 != wantLab.Subnet6 {
		t.Fatalf("rebuild recorded %+v, want subnets %s and %s", lab, wantLab.Subnet, wantLab.Subnet6)
	}
	for name, m := range wantLab.Members {
		if lab.Members[name] == nil || lab.Members[name].IP != m.IP {
			t.Errorf("rebuild recorded %s as %+v, want address %s", name, lab.Members[name], m.IP)
		}
	}
	if len(got[0].Problems) > 0 || len(got[0].Notes) > 0 {
		t.Errorf("rebuild: notes %q, problems %q", got[0].Notes, got[0].Problems)
	}
	// Plan rewrites only pve1, whose Address line wglink writes the other
	// way round.
	_, p := l.plan(yaml, Options{})
	if m := members(p, "lab"); len(p.Problems) > 0 || m["pve1"].Action == Keep || m["nas"].Action != Keep || m["pi"].Action != Keep {
		t.Errorf("plan after rebuild:\n%s", render(p))
	}
}

// TestRebuildChecksAddresses (CF-09): rebuild checks each member's Address
// line as Load checks the state file. A config whose IPv4 address can't
// give the network's subnet isn't used, and the member is taken from its
// peers' configs instead; an IPv6 subnet that can't be one isn't recorded;
// an address that can't be a member's isn't recorded, and the member gets
// the one its peers' configs agree on. Each says why, and what rebuild
// saves loads.
func TestRebuildChecksAddresses(t *testing.T) {
	for _, c := range []struct {
		name    string
		address string // pve1's new Address line; %4 and %6 are its own addresses
		from    string // where rebuild says pve1 came from
		addr    bool   // pve1's address is recorded
		says    string // a note or problem
	}{
		{"IPv6 only", "Address = %6", "its peers' configs, key too (its config isn't usable)", true, "problem: pve1's wg-lab config has no IPv4 Address, so rebuild didn't use it"},
		{"no Address", "", "its peers' configs, key too (its config isn't usable)", true, "problem: pve1's wg-lab config has no IPv4 Address"},
		{"31-bit subnet", "Address = 10.99.0.1/31, %6", "its peers' configs, key too (its config isn't usable)", true, "problem: pve1's wg-lab config has Address 10.99.0.1/31, which wglink can't use (subnet 10.99.0.0/31: prefix length must be between /1 and /30)"},
		{"32-bit subnet", "Address = 10.99.0.1/32", "its peers' configs, key too (its config isn't usable)", true, "problem: pve1's wg-lab config has Address 10.99.0.1/32, which wglink can't use"},
		{"IPv4-mapped IPv6", "Address = %4, ::ffff:10.98.0.1/120", "its config", true, "problem: pve1's wg-lab config has Address ::ffff:10.98.0.1/120, which wglink can't use (IPv6 subnet ::ffff:10.98.0.0/120 isn't IPv6)"},
		{"124-bit IPv6 subnet", "Address = %4, fd00:1:2::1/124", "its config", true, "IPv6 subnet fd00:1:2::/124: prefix length must be between /32 and /120"},
		// Its peers agree on the address it had, so it keeps that one.
		{"network address", "Address = 10.99.0.0/24, %6", "its config", true, "note: pve1's address 10.99.0.0 is the network or broadcast address of 10.99.0.0/24; rebuild recorded 10.99.0.3 for it, from its peers' configs"},
		{"another subnet", "Address = 10.98.0.1/24, %6", "its config", true, "note: pve1 has 10.98.0.0/24 udp/51820, unlike the network's 10.99.0.0/24 udp/51820; plan will change it"},
	} {
		t.Run(c.name, func(t *testing.T) {
			// pve1 comes last in member order here. (Where it comes
			// doesn't decide the network's subnet any more: see
			// TestRebuildSubnetIsNotTheFirstConfigs.)
			yaml := base + "  lab: {ipv6: auto, members: [nas, pi, pve1]}\n"
			l := newLab(t, "pve1", "nas", "pi")
			l.apply(yaml, Options{})
			want, _ := state.Load(l.dir)
			conf := l.conf("pve1", "wg-lab")
			m := regexp.MustCompile(`(?m)^Address = (\S+), (\S+)\n`).FindStringSubmatch(conf)
			if m == nil {
				t.Fatalf("no Address line with two addresses:\n%s", l.public("pve1"))
			}
			line := strings.NewReplacer("%4", m[1], "%6", m[2]).Replace(c.address)
			if line != "" {
				line += "\n"
			}
			l.fakes["pve1"].WriteFile("wg-lab.conf", strings.Replace(conf, m[0], line, 1))
			os.Remove(filepath.Join(l.dir, state.FileName))

			got, err := l.session(yaml).Rebuild(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			says := strings.Join(append(prefixed("note: ", got[0].Notes), prefixed("problem: ", got[0].Problems)...), "\n")
			if !strings.Contains(says, c.says) {
				t.Errorf("rebuild says:\n%s\nwant %q", says, c.says)
			}
			var pve1 RebuiltMember
			for _, rm := range got[0].Members {
				if rm.Node == "pve1" {
					pve1 = rm
				}
			}
			if pve1.From != c.from {
				t.Errorf("pve1 from %q, want %q", pve1.From, c.from)
			}
			st, err := state.Load(l.dir)
			if err != nil {
				t.Fatalf("rebuild saved a state file that doesn't load: %v", err)
			}
			lab, wantLab := st.Networks["lab"], want.Networks["lab"]
			if lab.Subnet != wantLab.Subnet || lab.Subnet6 != wantLab.Subnet6 {
				t.Errorf("rebuild recorded subnets %s and %s, want %s and %s", lab.Subnet, lab.Subnet6, wantLab.Subnet, wantLab.Subnet6)
			}
			if ip := lab.Members["pve1"].IP; c.addr && ip != wantLab.Members["pve1"].IP || !c.addr && ip.IsValid() {
				t.Errorf("rebuild recorded pve1's address as %s", ip)
			}
			if _, p := l.plan(yaml, Options{}); len(p.Problems) > 0 || members(p, "lab")["pve1"].Action == Keep {
				t.Errorf("plan after rebuild:\n%s", render(p))
			}
		})
	}
}

func prefixed(prefix string, lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = prefix + l
	}
	return out
}

// TestPlanBadRecordedSubnet (CF-09): Load refuses such a state file, but if
// a recorded subnet of the wrong family reaches plan anyway, the allocator
// reports it as a plan problem instead of panicking.
func TestPlanBadRecordedSubnet(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	for _, c := range []struct {
		name string
		edit func(*state.Network)
		want string
	}{
		{"IPv6 subnet", func(n *state.Network) {
			n.Subnet = netip.MustParsePrefix("fd00:1:2::/64")
			n.Members["pve1"].IP = netip.MustParseAddr("fd00:1:2::1")
		}, "network lab: subnet fd00:1:2::/64 isn't IPv4"},
		{"IPv4 subnet as the IPv6 one", func(n *state.Network) {
			n.Subnet6 = netip.MustParsePrefix("10.98.0.0/24")
		}, "network lab: IPv6 subnet 10.98.0.0/24 isn't IPv6"},
	} {
		t.Run(c.name, func(t *testing.T) {
			yaml := labNet
			if c.name == "IPv4 subnet as the IPv6 one" {
				yaml = base + "  lab: {ipv6: auto, members: [pve1, nas]}\n"
			}
			s := l.session(yaml)
			c.edit(s.State.Networks["lab"])
			p, err := s.Plan(ctx, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(p.Problems, "\n"), c.want) {
				t.Errorf("problems %q, want %q", p.Problems, c.want)
			}
		})
	}
}

// TestRebuildPeersGiveBadAddress (CF-09): a member rebuild can't read is
// taken from its peers' configs, and an address there that can't be a
// member's, such as the subnet's network address, isn't taken.
func TestRebuildPeersGiveBadAddress(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	yaml := base + "  lab: {members: [pve1, nas, pi]}\n"
	l.apply(yaml, Options{})
	st, _ := state.Load(l.dir)
	pve1IP := st.Networks["lab"].Members["pve1"].IP.String()
	for _, peer := range []string{"nas", "pi"} {
		conf := l.conf(peer, "wg-lab")
		edited := strings.Replace(conf, "AllowedIPs = "+pve1IP+"/32", "AllowedIPs = 10.99.0.0/32", 1)
		if edited == conf {
			t.Fatalf("%s has no peer at %s:\n%s", peer, pve1IP, l.public(peer))
		}
		l.fakes[peer].WriteFile("wg-lab.conf", edited)
	}
	os.Remove(filepath.Join(l.fakes["pve1"].Dir, "wg-lab.conf"))
	os.Remove(filepath.Join(l.dir, state.FileName))
	got, err := l.session(yaml).Rebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m := got[0].Members[0]; m.Node != "pve1" || m.Addr.IsValid() || m.From != "not found (it has no wg-lab)" {
		t.Errorf("pve1 = %+v", m)
	}
	if _, err := state.Load(l.dir); err != nil {
		t.Errorf("rebuild saved a state file that doesn't load: %v", err)
	}
}
