package node

import (
	"slices"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
)

// CF-29: the probe dumped IPv6 routes only after the IPv4 dump succeeded,
// so a node where "ip -4 route" failed reported no IPv6 routes either.
func TestRouteDumpsAreIndependent(t *testing.T) {
	const (
		v4 = "192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.10\n"
		v6 = "fd12:3456:789a::/64 dev eth1 proto kernel metric 256 pref medium\n"
	)
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubbedIP(t, shell)
			for _, tc := range []struct {
				name   string
				stubs  map[string]string // a missing stub makes its dump fail
				routes []string
			}{
				{"both", map[string]string{"route4": v4, "route6": v6}, []string{"192.168.1.0/24 eth0", "fd12:3456:789a::/64 eth1"}},
				{"IPv4 fails", map[string]string{"route6": v6}, []string{"fd12:3456:789a::/64 eth1"}},
				{"IPv6 fails", map[string]string{"route4": v4}, []string{"192.168.1.0/24 eth0"}},
				{"both fail", map[string]string{}, nil},
			} {
				t.Run(tc.name, func(t *testing.T) {
					e := setup(t, shell, "none")
					for stub, text := range tc.stubs {
						e.WriteStub(stub, text)
					}
					f, err := e.n.Probe(ctx, nil)
					if err != nil {
						t.Fatal(err)
					}
					var got []string
					for _, r := range f.Routes {
						got = append(got, r.Prefix.String()+" "+r.Dev)
					}
					if !slices.Equal(got, tc.routes) {
						t.Errorf("routes = %q, want %q", got, tc.routes)
					}
				})
			}
		})
	}
}
