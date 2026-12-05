package ipam

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// CF-13: ResolveEach resolves the networks it can, and what a network that
// fails pins or has recorded stays taken.

func TestResolveEach(t *testing.T) {
	for _, tc := range []struct {
		name   string
		req    Request
		want   string // summary of the networks resolved
		failed string // the failed network's errors
		v6     map[string]string
	}{
		{
			name: "recorded subnet on a member's address",
			req: func() Request {
				r := base(
					Net{Name: "home", Members: members("pve1", "pi"), Prev: Assigned{Subnet: pfx("10.99.0.0/24"), Port: 51820}},
					Net{Name: "lab", Members: members("pve1", "nas"), Prev: Assigned{Subnet: pfx("10.99.1.0/24"), Port: 51821}},
					Net{Name: "web", Members: members("nas", "pi"), Prev: Assigned{Subnet: pfx("10.99.2.0/24"), Port: 51822}},
					Net{Name: "new", Members: members("nas", "pi")},
				)
				r.Used = map[string][]Use{"pve1": {{Prefix: pfx("10.99.1.0/24"), What: "address on eth1"}}}
				return r
			}(),
			// new keeps clear of lab's subnet and port.
			want: "home 10.99.0.0/24 51820 pi=10.99.0.2 pve1=10.99.0.1\n" +
				"new 10.99.3.0/24 51823 nas=10.99.3.1 pi=10.99.3.2\n" +
				"web 10.99.2.0/24 51822 nas=10.99.2.1 pi=10.99.2.2",
			failed: "network lab: subnet 10.99.1.0/24 overlaps 10.99.1.0/24 (address on eth1) on pve1 (picked earlier; pin a different one with --subnet)",
		},
		{
			name: "pinned subnet held against a later pin on a shared node",
			req: func() Request {
				r := base(
					Net{Name: "a", Subnet: pfx("10.50.0.0/24"), Members: members("x", "y")},
					Net{Name: "b", Subnet: pfx("10.50.0.0/25"), Members: members("y", "z")},
					Net{Name: "c", Members: members("z")},
				)
				r.Used = map[string][]Use{"x": {{Prefix: pfx("10.50.0.128/25"), What: "address on eth1"}}}
				return r
			}(),
			// a and b still pick their ports, which c keeps clear of.
			want:   "c 10.99.0.0/24 51822 z=10.99.0.1",
			failed: "network a: subnet 10.50.0.0/24 overlaps 10.50.0.128/25 (address on eth1) on x\nnetwork b: subnet 10.50.0.0/25 overlaps network a (10.50.0.0/24), which shares a node with it",
		},
		{
			name: "recorded port in use on the network's node",
			req: func() Request {
				r := base(
					Net{Name: "a", Members: members("x"), Prev: Assigned{Subnet: pfx("10.99.0.0/24"), Port: 51820}},
					Net{Name: "b", Members: members("y")},
					Net{Name: "c", Port: 51820, Members: members("x", "z")},
				)
				r.Ports = map[string][]uint16{"x": {51820}}
				return r
			}(),
			// b gets neither a's subnet nor its port; c's pin of that port
			// on a node it shares with a fails as if a had it.
			want:   "b 10.99.1.0/24 51821 y=10.99.1.1",
			failed: "network a: port 51820 is already in use on x (picked earlier; pin a different one with --port)\nnetwork c: port 51820 is already in use on x",
		},
		{
			name: "recorded port in use held against a pin on another shared node",
			req: func() Request {
				r := base(
					Net{Name: "a", Members: members("x", "y"), Prev: Assigned{Subnet: pfx("10.99.0.0/24"), Port: 51820}},
					Net{Name: "c", Port: 51820, Members: members("y", "z")},
				)
				r.Ports = map[string][]uint16{"x": {51820}}
				return r
			}(),
			// The port is free on y and z, but a keeps it, and a and c
			// share y.
			want:   "",
			failed: "network a: port 51820 is already in use on x (picked earlier; pin a different one with --port)\nnetwork c: port 51820 is also used by network a, which shares a node with it",
		},
		{
			name: "pinned IPv6 subnet held",
			req: func() Request {
				r := base(
					Net{Name: "a", IPv6: true, Subnet6: pfx("fd00:1::/64"), Members: members("x", "y")},
					Net{Name: "b", IPv6: true, Subnet6: pfx("fd00:1::/64"), Members: members("y", "z")},
					Net{Name: "c", Members: members("z")},
				)
				r.Used = map[string][]Use{"x": {{Prefix: pfx("fd00:1::/48"), What: "address on eth1"}}}
				return r
			}(),
			want:   "c 10.99.2.0/24 51822 z=10.99.2.1",
			failed: "network a: IPv6 subnet fd00:1::/64 overlaps fd00:1::/48 (address on eth1) on x\nnetwork b: IPv6 subnet fd00:1::/64 overlaps network a (fd00:1::/64), which shares a node with it",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, failed, err := ResolveEach(tc.req)
			if err != nil {
				t.Fatal(err)
			}
			if got := summary(res); got != tc.want {
				t.Errorf("resolved:\n%s\nwant:\n%s", got, tc.want)
			}
			var errs []string
			for _, name := range slices.Sorted(maps.Keys(failed)) {
				errs = append(errs, failed[name].Error())
			}
			if got := strings.Join(errs, "\n"); got != tc.failed {
				t.Errorf("failed:\n%s\nwant:\n%s", got, tc.failed)
			}
			// Resolve fails as a whole, with the same errors.
			if _, err := Resolve(tc.req); err == nil || err.Error() != tc.failed {
				t.Errorf("Resolve: %v", err)
			}
		})
	}
}

func TestResolveEachRequestError(t *testing.T) {
	r := base(Net{Name: "lab", Members: members("a")})
	r.Pool = pfx("fd00::/48")
	if res, failed, err := ResolveEach(r); err == nil || res != nil || failed != nil {
		t.Errorf("got %v %v %v", res, failed, err)
	}
}
