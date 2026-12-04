package ipam

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/config"
)

// TestBadRecordedSubnets (CF-09): recorded subnets come from the state
// file, and the allocator used to convert addresses to IPv4 without
// looking, so an IPv6 subnet in the IPv4 field panicked. Resolve must
// report it, never panic, and never hand out the wrong family.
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
			res, err := Resolve(base(Net{Name: "lab", IPv6: c.ipv6, Members: members("a", "b"), Prev: c.prev}))
			if err == nil {
				checkFamilies(t, res["lab"], c.ipv6)
				t.Fatal("Resolve took the recorded subnets")
			}
			if want := "network lab: " + map[bool]string{false: "subnet fd00:1:2::/64 isn't IPv4", true: "IPv6 subnet 10.98.0.0/24 isn't IPv6"}[c.ipv6]; !strings.Contains(err.Error(), want) {
				t.Errorf("error %q, want %q", err, want)
			}
		})
	}
	// Control: a sane recorded subnet is kept.
	res, err := Resolve(base(Net{Name: "lab", Members: members("a", "b"), Prev: Assigned{Subnet: pfx("10.99.7.0/24"), Port: 51820}}))
	if err != nil || res["lab"].Subnet != pfx("10.99.7.0/24") {
		t.Errorf("sane subnet: %v, %v", res["lab"], err)
	}
}

// checkFamilies fails if a has a subnet or address of the wrong family, or
// an IPv4 subnet with host bits set, which the state file can't record.
func checkFamilies(t *testing.T, a *Assigned, ipv6 bool) {
	t.Helper()
	if !a.Subnet.Addr().Is4() || a.Subnet != a.Subnet.Masked() || ipv6 && !is6(a.Subnet6.Addr()) {
		t.Errorf("Resolve kept subnets %s and %s", a.Subnet, a.Subnet6)
	}
	for node, addr := range a.Addrs {
		if !addr.Is4() || !a.Subnet.Contains(addr) {
			t.Errorf("%s got IPv4 address %s", node, addr)
		}
	}
	for node, addr := range a.Addrs6 {
		if !is6(addr) || !a.Subnet6.Contains(addr) {
			t.Errorf("%s got IPv6 address %s", node, addr)
		}
	}
}

// TestResolveBadInput (CF-09): whatever Resolve is given, from wglink.yaml,
// the state file or a caller that skipped their checks, it returns an
// error or a result of the right families. It never panics.
func TestResolveBadInput(t *testing.T) {
	fixed := func(s string) config.AddrSpec {
		a, err := config.ParseAddrSpec(s)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	const pool, isnt4, isnt6 = "must be an IPv4 network address", "isn't IPv4", "isn't IPv6"
	for _, c := range []struct {
		name string
		req  func(*Request)
		net  Net
		want string // in the error; "" if a result of the right families will do
	}{
		{"IPv6 pool", func(r *Request) { r.Pool = pfx("fd00::/48") }, Net{}, pool},
		{"pool with host bits", func(r *Request) { r.Pool = pfx("10.99.0.1/16") }, Net{}, pool},
		{"no pool", func(r *Request) { r.Pool = netip.Prefix{} }, Net{}, pool},
		{"prefix longer than 32 bits", func(r *Request) { r.Prefix = 33 }, Net{}, pool},
		{"fixed IPv6 subnet", nil, Net{Subnet: pfx("fd00:1:2::/64")}, isnt4},
		{"fixed IPv4-mapped subnet", nil, Net{Subnet: pfx("::ffff:10.99.0.0/120")}, isnt4},
		{"fixed IPv6 subnet, host pin", nil, Net{Subnet: pfx("fd00:1:2::/64"), Members: []Member{{Node: "a", Addr: fixed(".5")}, {Node: "b"}}}, isnt4},
		{"fixed IPv4 subnet as the IPv6 one", nil, Net{IPv6: true, Subnet6: pfx("10.98.0.0/24")}, isnt6},
		{"fixed IPv4-mapped IPv6 subnet", nil, Net{IPv6: true, Subnet6: pfx("::ffff:10.98.0.0/120")}, isnt6},
		{"recorded IPv4-mapped subnet", nil, Net{Prev: Assigned{Subnet: pfx("::ffff:10.99.0.0/120")}}, isnt4},
		{"recorded IPv4-mapped IPv6 subnet", nil, Net{IPv6: true, Prev: Assigned{Subnet6: pfx("::ffff:10.98.0.0/120")}}, isnt6},
		{"recorded 32-bit subnet", nil, Net{Prev: Assigned{Subnet: pfx("10.99.0.1/32")}}, ""},
		{"recorded 0-bit subnet", nil, Net{Prev: Assigned{Subnet: pfx("0.0.0.0/0")}}, ""},
		{"recorded 128-bit IPv6 subnet", nil, Net{IPv6: true, Prev: Assigned{Subnet6: pfx("fd00::1/128")}}, ""},
		{"recorded addresses of every kind", nil, Net{IPv6: true, Prev: Assigned{Subnet: pfx("10.99.0.0/24"), Addrs: map[string]netip.Addr{
			"a": ip("fd00:1:2::1"), "b": ip("::ffff:10.99.0.2"), "c": ip("fe80::1%eth0"), "d": {}, "e": ip("10.98.0.1"), "f": ip("10.99.0.0"),
		}}}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := c.net
			n.Name = "lab"
			if n.Members == nil {
				n.Members = members("a", "b", "c", "d", "e", "f")
			}
			req := base(n)
			if c.req != nil {
				c.req(&req)
			}
			res, err := Resolve(req)
			switch {
			case err == nil && c.want != "":
				t.Errorf("Resolve took it, want an error with %q", c.want)
			case err == nil:
			case !strings.Contains(err.Error(), c.want):
				t.Errorf("error %q, want %q", err, c.want)
				return
			default:
				return
			}
			checkFamilies(t, res["lab"], n.IPv6)
		})
	}
}

// TestAddr6BadInput (CF-09): status and `net list` call Addr6 with values
// from the state file. Anything but an IPv4 subnet, an address in it and an
// IPv6 subnet gives false, not a panic or an IPv4-mapped address.
func TestAddr6BadInput(t *testing.T) {
	v4, v6, a := pfx("10.99.0.0/24"), pfx("fd00:1:2::/64"), ip("10.99.0.5")
	if got, ok := Addr6(v4, v6, a); !ok || got != ip("fd00:1:2::5") {
		t.Fatalf("control: %s, %v", got, ok)
	}
	for _, c := range []struct {
		name            string
		subnet, subnet6 netip.Prefix
		ip              netip.Addr
	}{
		{"no subnet", netip.Prefix{}, v6, a},
		{"no IPv6 subnet", v4, netip.Prefix{}, a},
		{"no address", v4, v6, netip.Addr{}},
		{"IPv6 subnet as the IPv4 one", v6, v6, ip("fd00:1:2::5")},
		{"IPv6 address", v4, v6, ip("fd00:1:2::5")},
		{"IPv4 subnet as the IPv6 one", v4, pfx("10.98.0.0/24"), a},
		{"IPv4-mapped IPv6 subnet", v4, pfx("::ffff:10.98.0.0/120"), a},
		{"address outside the subnet", v4, v6, ip("10.98.0.5")},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got, ok := Addr6(c.subnet, c.subnet6, c.ip); ok {
				t.Errorf("Addr6 = %s", got)
			}
		})
	}
}
