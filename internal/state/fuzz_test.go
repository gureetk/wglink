package state

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/gureetk/wglink/internal/ipam"
	"github.com/gureetk/wglink/internal/wgconf"
)

// FuzzLoad (CF-09): whatever wglink.state.json holds, Load refuses it or
// returns a state the rest of wglink can use: no null entries, subnets of
// the right family, shape and size, member addresses inside their subnet
// and without a zone, valid keys. The allocator and Addr6 take it without
// panicking, and what Save writes from it Load takes again, unchanged.
//
// The checks below are written out rather than calling Check, so that they
// don't depend on the code they test. CI runs the seeds only; to search
// further, run: go test -run '^$' -fuzz FuzzLoad ./internal/state
func FuzzLoad(f *testing.F) {
	const pve1 = `"pve1": {"ip": "10.99.0.1", "pubkey": "` + goodKey + `", "applied": "abc", "psks": {"nas": "def"}}`
	for _, seed := range []string{
		`{"version": 1, "networks": {` + lab(`"`+goodKey+`"`) + `}}`,
		`{"version": 1, "networks": {"lab": {"iface": "wg-lab", "subnet": "10.99.0.0/24", "subnet6": "fd00:1:2::/64", "port": 51820, "members": {` + pve1 + `}}}}`,
		`{"version": 1, "networks": {"lab": {"subnet": "10.99.0.0/30", "subnet6": "fd00:1:2::/120", "members": {"a": {"ip": "10.99.0.1"}, "b": {"ip": "10.99.0.2"}}}}}`,
		`{"version": 1, "networks": {"lab": {"members": {"pve1": {"pubkey": "` + goodKey + `"}}}, "home": {"members": null}}}`,
		`{"version": 1, "networks": {}}`,
		`{"version": 1, "networks": null}`,
		`{"version": 1}`,
		`{}`,
		``,
		`null`,
		`{"version": 2, "networks": {}}`,
		`{"version": 1, "networks": {"lab": null}}`,
		`{"version": 1, "networks": {"lab": {"subnet": "10.99.0.0/24", "members": {"pve1": null}}}}`,
		`{"version": 1, "networks": {"lab": {"subnet": "fd00:1:2::/64", "members": {"pve1": {"ip": "fd00:1:2::1"}}}}}`,
		`{"version": 1, "networks": {"lab": {"subnet": "::ffff:10.99.0.0/120", "members": {"pve1": {"ip": "::ffff:10.99.0.1"}}}}}`,
		`{"version": 1, "networks": {"lab": {"subnet": "10.99.0.0/24", "subnet6": "10.98.0.0/24", "members": {}}}}`,
		`{"version": 1, "networks": {"lab": {"subnet": "10.99.0.5/24", "members": {"pve1": {"ip": "10.99.0.6"}}}}}`,
		`{"version": 1, "networks": {"lab": {"subnet": "10.99.0.0/31", "members": {"pve1": {"ip": "10.99.0.1"}}}}}`,
		`{"version": 1, "networks": {"lab": {"subnet": "10.99.0.0/24", "subnet6": "fd00:1:2::/124", "members": {}}}}`,
		`{"version": 1, "networks": {"lab": {"subnet": "10.99.0.0/24", "members": {"pve1": {"ip": "10.98.0.1"}}}}}`,
		`{"version": 1, "networks": {"lab": {"subnet": "10.99.0.0/24", "members": {"pve1": {"ip": "10.99.0.255"}}}}}`,
		`{"version": 1, "networks": {"lab": {"members": {"pve1": {"ip": "10.99.0.1"}}}}}`,
		`{"version": 1, "networks": {"lab": {"subnet": "10.99.0.0/24", "members": {"pve1": {"ip": "fe80::1%eth0"}}}}}`,
		`{"version": 1, "networks": {"lab": {"subnet": "10.99.0.0/24", "members": {"pve1": {"pubkey": "not-a-key"}}}}}`,
		`{"version": 1, "networks": {"lab": {"subnet": "10.99.0.0/24", "members": {"pve1": {"ip": "10.99.0.1"}, "pve1": null}}}}`,
		`{"version": 1, "networks": {"lab": {"subnet": "10.99.0.0/24", "port": 70000, "members": {}}}}`,
		`{"version": 1, "networks": {"lab": {"subnet": "10.99.0.0/24", "bogus": 1, "members": {}}}}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, FileName), data, 0o644); err != nil {
			t.Fatal(err)
		}
		st, err := Load(dir)
		if err != nil {
			return
		}
		if st.Networks == nil {
			t.Fatal("Load returned no networks map")
		}
		req := ipam.Request{Pool: netip.MustParsePrefix("10.99.0.0/16"), Prefix: 24, BasePort: 51820, Seed: "fuzz"}
		for name, n := range st.Networks {
			if n == nil || n.Members == nil {
				t.Fatalf("network %q: %+v", name, n)
			}
			if p := n.Subnet; p.IsValid() && (!p.Addr().Is4() || p != p.Masked() || p.Bits() < 1 || p.Bits() > 30) {
				t.Fatalf("network %q: subnet %s", name, p)
			}
			if p := n.Subnet6; p.IsValid() && (!p.Addr().Is6() || p.Addr().Is4In6() || p != p.Masked() || p.Bits() < 32 || p.Bits() > 120) {
				t.Fatalf("network %q: subnet6 %s", name, p)
			}
			var members []ipam.Member
			for member, m := range n.Members {
				if m == nil {
					t.Fatalf("network %q, member %q: nil", name, member)
				}
				if ip := m.IP; ip.IsValid() {
					first, last := n.Subnet.Masked().Addr(), netip.Addr{}
					if n.Subnet.IsValid() {
						b := first.As4()
						host := uint32(1)<<(32-n.Subnet.Bits()) - 1
						last = netip.AddrFrom4([4]byte{b[0] | byte(host>>24), b[1] | byte(host>>16), b[2] | byte(host>>8), b[3] | byte(host)})
					}
					if !ip.Is4() || ip.Zone() != "" || !n.Subnet.Contains(ip) || ip == first || ip == last {
						t.Fatalf("network %q, member %q: ip %q in subnet %s", name, member, ip, n.Subnet)
					}
					if a6, ok := ipam.Addr6(n.Subnet, n.Subnet6, ip); ok && (!a6.Is6() || a6.Is4In6() || !n.Subnet6.Contains(a6)) {
						t.Fatalf("network %q, member %q: Addr6 gave %s", name, member, a6)
					}
				}
				if m.PubKey != "" && !wgconf.ValidKey(m.PubKey) {
					t.Fatalf("network %q, member %q: pubkey %q", name, member, m.PubKey)
				}
				n.NodeName(m.PubKey)
				members = append(members, ipam.Member{Node: member})
			}
			n.Addrs()
			req.Networks = append(req.Networks, ipam.Net{
				Name: name, IPv6: n.Subnet6.IsValid(), Members: members,
				Prev: ipam.Assigned{Subnet: n.Subnet, Subnet6: n.Subnet6, Port: n.Port, Addrs: n.Addrs()},
			})
		}
		// The allocator may refuse (two networks can share a subnet in
		// a state file), but must not panic on what Load took.
		if res, err := ipam.Resolve(req); err == nil {
			for name, a := range res {
				if !a.Subnet.Addr().Is4() || a.Subnet6.IsValid() && (!a.Subnet6.Addr().Is6() || a.Subnet6.Addr().Is4In6()) {
					t.Fatalf("network %q: Resolve gave %s and %s", name, a.Subnet, a.Subnet6)
				}
			}
		}

		// What Save writes, Load takes, and Save writes the same again.
		if err := st.Save(dir); err != nil {
			t.Fatal(err)
		}
		saved, _ := os.ReadFile(filepath.Join(dir, FileName))
		again, err := Load(dir)
		if err != nil {
			t.Fatalf("Load refused what Save wrote: %v\n%s", err, saved)
		}
		if err := again.Save(dir); err != nil {
			t.Fatal(err)
		}
		if resaved, _ := os.ReadFile(filepath.Join(dir, FileName)); !bytes.Equal(saved, resaved) {
			t.Fatalf("Save, Load, Save changed the file:\n%s\n%s", saved, resaved)
		}
	})
}
