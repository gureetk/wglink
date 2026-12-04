package ipam

import (
	"net/netip"
	"testing"

	"github.com/gureetk/wglink/internal/knownfail"
)

// TestBadRecordedSubnets is a red test for CF-09: recorded subnets come
// from the state file, which nothing checks, and the allocator converts
// addresses to IPv4 without looking, so an IPv6 subnet in the IPv4 field
// panics. Resolve must report it or pick afresh, never panic, and never
// hand out the wrong family.
func TestBadRecordedSubnets(t *testing.T) {
	for _, c := range []struct {
		name string
		ipv6 bool
		prev Assigned
	}{
		{"IPv6 subnet as the IPv4 one", false, Assigned{Subnet: pfx("fd00:1:2::/64"), Port: 51820}},
		{"IPv6 subnet and address as the IPv4 ones", false, Assigned{Subnet: pfx("fd00:1:2::/64"), Port: 51820, Addrs: map[string]netip.Addr{"a": ip("fd00:1:2::1")}}},
		{"IPv4 subnet as the IPv6 one", true, Assigned{Subnet: pfx("10.99.0.0/24"), Subnet6: pfx("10.98.0.0/24"), Port: 51820}},
	} {
		t.Run(c.name, func(t *testing.T) {
			// Today an IPv6 subnet in the IPv4 field panics in the
			// allocator, and an IPv4 one in the IPv6 field gives out
			// IPv4-mapped addresses.
			want := knownfail.Message("Resolve kept subnets", "got IPv4 address", "got IPv6 address").OrPanic("As4 called on IPv6 address")
			knownfail.Run(t, "CF-09", 1, want, func(t testing.TB) {
				res, err := Resolve(base(Net{Name: "lab", IPv6: c.ipv6, Members: members("a", "b"), Prev: c.prev}))
				if err != nil {
					return
				}
				a := res["lab"]
				if !a.Subnet.Addr().Is4() || c.ipv6 && (!a.Subnet6.Addr().Is6() || a.Subnet6.Addr().Is4In6()) {
					t.Errorf("Resolve kept subnets %s and %s", a.Subnet, a.Subnet6)
				}
				for node, addr := range a.Addrs {
					if !addr.Is4() {
						t.Errorf("%s got IPv4 address %s", node, addr)
					}
				}
				for node, addr := range a.Addrs6 {
					if !addr.Is6() || addr.Is4In6() {
						t.Errorf("%s got IPv6 address %s", node, addr)
					}
				}
			})
		})
	}
	// Control: a sane recorded subnet is kept.
	res, err := Resolve(base(Net{Name: "lab", Members: members("a", "b"), Prev: Assigned{Subnet: pfx("10.99.7.0/24"), Port: 51820}}))
	if err != nil || res["lab"].Subnet != pfx("10.99.7.0/24") {
		t.Errorf("sane subnet: %v, %v", res["lab"], err)
	}
}
