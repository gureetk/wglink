package ipam

import "testing"

// CF-29: a network that clashes with several others named them in the
// order a map gave them, so the same plan read differently from run to
// run. They are named in name order now.
func TestClashesInNameOrder(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  Request
		want string
	}{
		{
			name: "subnet",
			req: base(
				Net{Name: "a", Members: members("x", "p"), Prev: Assigned{Subnet: pfx("10.99.0.0/24"), Port: 51820}},
				Net{Name: "b", Members: members("x", "q"), Prev: Assigned{Subnet: pfx("10.99.1.0/24"), Port: 51821}},
				Net{Name: "c", Members: members("x", "r"), Prev: Assigned{Subnet: pfx("10.99.2.0/24"), Port: 51822}},
				Net{Name: "d", Members: members("x", "s"), Prev: Assigned{Subnet: pfx("10.99.3.0/24"), Port: 51823}},
				Net{Name: "z", Subnet: pfx("10.99.0.0/22"), Members: members("x", "y")},
			),
			want: "network z: subnet 10.99.0.0/22 overlaps network a (10.99.0.0/24), which shares a node with it\n" +
				"network z: subnet 10.99.0.0/22 overlaps network b (10.99.1.0/24), which shares a node with it\n" +
				"network z: subnet 10.99.0.0/22 overlaps network c (10.99.2.0/24), which shares a node with it\n" +
				"network z: subnet 10.99.0.0/22 overlaps network d (10.99.3.0/24), which shares a node with it",
		},
		{
			name: "port",
			req: base(
				Net{Name: "a", Members: members("p", "w"), Prev: Assigned{Subnet: pfx("10.99.0.0/24"), Port: 51820}},
				Net{Name: "b", Members: members("q", "w2"), Prev: Assigned{Subnet: pfx("10.99.1.0/24"), Port: 51820}},
				Net{Name: "c", Members: members("r", "w3"), Prev: Assigned{Subnet: pfx("10.99.2.0/24"), Port: 51820}},
				Net{Name: "d", Members: members("s", "w4"), Prev: Assigned{Subnet: pfx("10.99.3.0/24"), Port: 51820}},
				Net{Name: "z", Port: 51820, Members: members("p", "q", "r", "s")},
			),
			want: "network z: port 51820 is also used by network a, which shares a node with it",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Map order changes from one range to the next; a fixed
			// order has to come out the same every time.
			for range 50 {
				_, failed, err := ResolveEach(tc.req)
				if err != nil {
					t.Fatal(err)
				}
				if got := failed["z"]; got == nil || got.Error() != tc.want {
					t.Fatalf("z: %v\nwant:\n%s", got, tc.want)
				}
			}
		})
	}
}
