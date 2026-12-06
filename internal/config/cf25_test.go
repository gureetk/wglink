package config

import (
	"net/netip"
	"strings"
	"testing"
)

// CF-25: members keep one shape and their comments through edits; a
// member's values must be plain values, each key given once; and
// SetMemberRoutes on a network without members is an error, not a panic.

const commentedList = `version: 1
nodes:
  pve1: {ssh: pve1}
  nas: {ssh: nas}
  pi: {ssh: pi}
networks:
  lab:
    # who is in
    members: # three for now
      # the hypervisor first
      - pve1 # the big one
      - nas # storage
      - pi # garage
      # more to come
    mtu: 1380
`

// comments are every comment in commentedList.
var comments = []string{"# who is in", "# three for now", "# the hypervisor first", "# the big one", "# storage", "# garage", "# more to come"}

func hasComments(t *testing.T, what, got string) {
	t.Helper()
	for _, c := range comments {
		if strings.Count(got, c) != 1 {
			t.Errorf("%s: %q appears %d times:\n%s", what, c, strings.Count(got, c), got)
		}
	}
}

// TestMemberCommentsRoundTrip: "wglink ip lab nas .10" on a list of
// members with comments turns it into a map and keeps every comment, each
// once; so do routes set and cleared, and removing a member. Before, the
// map was built from bare names, so every member comment went, and it
// collapsed back to a list once every member was automatic again.
func TestMemberCommentsRoundTrip(t *testing.T) {
	d, err := ParseDoc([]byte(commentedList))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetMember("lab", "nas", mustAddr(t, ".10")); err != nil {
		t.Fatal(err)
	}
	got := render(t, d)
	hasComments(t, "ip .10", got)
	if !strings.Contains(got, "      pve1: auto # the big one\n      nas: \".10\" # storage\n      pi: auto # garage\n") {
		t.Errorf("ip .10: members:\n%s", got)
	}

	lan := []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}
	if err := d.SetMemberRoutes("lab", "nas", lan); err != nil {
		t.Fatal(err)
	}
	got = render(t, d)
	hasComments(t, "routes", got)
	if !strings.Contains(got, `nas: {ip: ".10", routes: [192.168.50.0/24]} # storage`) {
		t.Errorf("routes: members:\n%s", got)
	}
	if err := d.SetMemberRoutes("lab", "nas", nil); err != nil {
		t.Fatal(err)
	}
	got = render(t, d)
	hasComments(t, "routes cleared", got)
	if !strings.Contains(got, "      nas: \".10\" # storage\n") {
		t.Errorf("routes cleared: members:\n%s", got)
	}
	if err := d.SetMember("lab", "nas", AddrSpec{}); err != nil {
		t.Fatal(err)
	}
	got = render(t, d)
	hasComments(t, "routes cleared, ip auto", got)
	if !strings.Contains(got, "      pve1: auto # the big one\n") || !strings.Contains(got, "      nas: auto # storage\n") {
		t.Errorf("routes cleared, ip auto: members:\n%s", got)
	}

	// Every member is automatic again, and one is removed: still a map.
	if !d.RemoveMember("lab", "pi") {
		t.Fatal("pi not removed")
	}
	got = render(t, d)
	if strings.Contains(got, "members: [") || !strings.Contains(got, "pve1: auto # the big one") {
		t.Errorf("after removing pi:\n%s", got)
	}
	inv, err := d.Inventory()
	if err != nil {
		t.Fatal(err)
	}
	if ms := inv.Networks["lab"].Members; len(ms) != 2 || ms[0].Name != "pve1" || ms[1].Name != "nas" || ms[1].Addr.Kind != AddrAuto {
		t.Errorf("members = %+v", ms)
	}
}

// TestMemberCommentsOfABlockMap: comments on a map of members, above,
// after and below an entry, stay where they are through edits.
func TestMemberCommentsOfABlockMap(t *testing.T) {
	src := `version: 1
nodes:
  pve1: {ssh: pve1}
  nas: {ssh: nas}
networks:
  lab:
    members:
      # pinned for the router
      pve1: .1 # the gateway
      nas: auto # storage
`
	d, err := ParseDoc([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}
	if err := d.SetMemberRoutes("lab", "pve1", lan); err != nil {
		t.Fatal(err)
	}
	if err := d.SetMember("lab", "nas", mustAddr(t, ".2")); err != nil {
		t.Fatal(err)
	}
	got := render(t, d)
	for _, want := range []string{
		"      # pinned for the router\n      pve1: {ip: .1, routes: [192.168.50.0/24]} # the gateway\n",
		"      nas: \".2\" # storage\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	if strings.Count(got, "# the gateway") != 1 {
		t.Errorf("the comment after pve1's address is there %d times:\n%s", strings.Count(got, "# the gateway"), got)
	}
}

// TestMemberCommentsOfAFlowList: a flow list's own comments, after it and
// above it, stay where they read the same when it becomes a map, and once.
func TestMemberCommentsOfAFlowList(t *testing.T) {
	for _, c := range []struct{ name, members, want string }{
		{"after", "    members: [pve1, nas] # two for now\n",
			"    members: # two for now\n      pve1: auto\n      nas: \".10\"\n    mtu: 1380\n"},
		{"after and above", "    members: # who is in\n      # two for now\n      [pve1, nas] # more later\n",
			"    members: # who is in\n      # two for now\n      # more later\n      pve1: auto\n      nas: \".10\"\n    mtu: 1380\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			src := "version: 1\nnodes:\n  pve1: {ssh: pve1}\n  nas: {ssh: nas}\nnetworks:\n  lab:\n" + c.members + "    mtu: 1380\n"
			d, err := ParseDoc([]byte(src))
			if err != nil {
				t.Fatal(err)
			}
			if err := d.SetMember("lab", "nas", mustAddr(t, ".10")); err != nil {
				t.Fatal(err)
			}
			got := render(t, d)
			if !strings.HasSuffix(got, c.want) {
				t.Errorf("want it to end\n%s\ngot\n%s", c.want, got)
			}
			again, err := ParseDoc([]byte(got))
			if err != nil {
				t.Fatal(err)
			}
			if twice := render(t, again); twice != got {
				t.Errorf("read and written again:\n%s", twice)
			}
		})
	}
}

// TestListFootComment: listToMap puts a comment below the list below its
// last member (the parser leaves none there today).
func TestListFootComment(t *testing.T) {
	n := mapping()
	seq := flowSeq()
	seq.Content = append(seq.Content, scalar("pve1"))
	seq.FootComment = "# below"
	setKey(n, "members", seq)
	m := listToMap(n, seq)
	if len(m.Content) != 2 || m.Content[0].FootComment != "# below" {
		t.Errorf("members = %+v", m.Content)
	}
}

// TestMemberValuesMustBeScalars: each value of a member is a plain value.
// Before, "{ip: [1, 2]}" and "{ip: {a: 1}}" read as auto.
func TestMemberValuesMustBeScalars(t *testing.T) {
	for _, c := range []struct{ members, want string }{
		{"{nas: {ip: [1, 2]}}", "ip: want an address"},
		{"{nas: {ip: {a: 1}}}", "ip: want an address"},
		{"{nas: {routes: [[192.168.50.0/24]]}}", "routes: want a list of subnets"},
		{"{nas: {routes: [{a: 1}]}}", "routes: want a list of subnets"},
		{"{? [nas, pi] : auto}", "want node names"},
		{"{nas: {? [ip] : .10}}", "want ip and routes as keys"},
	} {
		_, err := Parse("wglink.yaml", []byte("version: 1\nnodes:\n  nas: {ssh: nas}\n  pi: {ssh: pi}\nnetworks:\n  lab:\n    members: "+c.members+"\n"))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("members: %s: %v, want %q", c.members, err, c.want)
		}
	}
}

// TestMemberKeysOnce: a key given twice in a member is refused. Before,
// the last one counted.
func TestMemberKeysOnce(t *testing.T) {
	for _, c := range []struct{ member, want string }{
		{"{ip: .10, ip: .11}", "ip is given twice"},
		{"{routes: [192.168.50.0/24], routes: [192.168.60.0/24]}", "routes is given twice"},
		{"{ip: .10, routes: [192.168.50.0/24], ip: auto}", "ip is given twice"},
	} {
		_, err := Parse("wglink.yaml", []byte("version: 1\nnodes:\n  nas: {ssh: nas}\nnetworks:\n  lab:\n    members:\n      nas: "+c.member+"\n"))
		if err == nil || !strings.Contains(err.Error(), "member nas: "+c.want) {
			t.Errorf("nas: %s: %v, want %q", c.member, err, c.want)
		}
	}
	// A null ip is automatic, as a null member is.
	inv, err := Parse("wglink.yaml", []byte("version: 1\nnodes:\n  nas: {ssh: nas}\nnetworks:\n  lab:\n    members:\n      nas: {ip: ~, routes: [192.168.50.0/24]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m := inv.Networks["lab"].Members[0]; m.Addr.Kind != AddrAuto || len(m.Routes) != 1 {
		t.Errorf("nas = %+v", m)
	}
}

// TestSetMemberRoutesWithoutMembers: a network without a members key, or
// with a null one, has no member to give routes to. Before, the call
// dereferenced nil (the CLI checks membership first, so it couldn't get
// there).
func TestSetMemberRoutesWithoutMembers(t *testing.T) {
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}
	for _, members := range []string{"", "    members:\n", "    members: ~\n", "    members: [pi]\n"} {
		d, err := ParseDoc([]byte("version: 1\nnodes:\n  nas: {ssh: nas}\n  pi: {ssh: pi}\nnetworks:\n  lab:\n    mtu: 1380\n" + members))
		if err != nil {
			t.Fatal(err)
		}
		for _, routes := range [][]netip.Prefix{lan, nil} {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("members %q, routes %v: panic: %v", members, routes, r)
					}
				}()
				if err := d.SetMemberRoutes("lab", "nas", routes); err == nil || err.Error() != "nas isn't in network lab" {
					t.Errorf("members %q, routes %v: %v", members, routes, err)
				}
			}()
		}
	}
}

// TestClearedRoutesLeaveTheAddress: a member's {ip: X, routes: [...]}
// whose routes are cleared is written back as X, with the map's comments,
// when nothing else is in the map: a person writes it that way. A map
// laid out in blocks, or with a comment inside, stays a map. Before, every
// such entry stayed {ip: X} (Stage 5 sign-off, optional suggestion 2).
func TestClearedRoutesLeaveTheAddress(t *testing.T) {
	for _, c := range []struct{ name, member, want string }{
		{"flow", "      # the NAS\n      nas: {ip: \".10\", routes: [192.168.50.0/24]} # storage\n", "      # the NAS\n      nas: \".10\" # storage\n"},
		{"plain host part", "      nas: {ip: .10, routes: [192.168.50.0/24]}\n", "      nas: .10\n"},
		{"ip last", "      nas: {routes: [192.168.50.0/24], ip: \".20\"}\n", "      nas: \".20\"\n"},
		{"null ip", "      nas: {ip: ~, routes: [192.168.50.0/24]}\n", "      nas: auto\n"},
		{"block", "      nas:\n        ip: .10\n        routes: [192.168.50.0/24]\n", "      nas:\n        ip: .10\n"},
		{"block, a comment inside", "      nas:\n        ip: .10 # pinned\n        routes: [192.168.50.0/24]\n", "      nas:\n        ip: .10 # pinned\n"},
		// The encoder lays out what is left as it can; the comment stays.
		{"flow, a comment inside", "      nas: {ip: .10, # pinned\n        routes: [192.168.50.0/24]}\n", "      nas: {ip: .10, # pinned\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, err := ParseDoc([]byte("version: 1\nnodes:\n  pve1: {ssh: pve1}\n  nas: {ssh: nas}\nnetworks:\n  lab:\n    members:\n      pve1: auto\n" + c.member + "    mtu: 1380\n"))
			if err != nil {
				t.Fatal(err)
			}
			if err := d.SetMemberRoutes("lab", "nas", nil); err != nil {
				t.Fatal(err)
			}
			got := render(t, d)
			if !strings.Contains(got, "      pve1: auto\n"+c.want) || !strings.Contains(got, "    mtu: 1380\n") {
				t.Errorf("routes cleared:\n%s", got)
			}
			inv, err := d.Inventory()
			if err != nil {
				t.Fatal(err)
			}
			if m, _ := inv.Networks["lab"].Member("nas"); len(m.Routes) != 0 || strings.Contains(c.name, "null") != (m.Addr.Kind == AddrAuto) {
				t.Errorf("nas = %+v", m)
			}
		})
	}
}

// TestPinnedAddressGoesFirst: an address set on a member that has only
// routes goes first in its map, as README writes it. Before, it came
// last: {routes: [...], ip: ".10"}.
func TestPinnedAddressGoesFirst(t *testing.T) {
	for _, c := range []struct{ name, member, want string }{
		{"flow", "      nas: {routes: [192.168.50.0/24]} # storage\n", "      nas: {ip: \".10\", routes: [192.168.50.0/24]} # storage\n"},
		{"block", "      nas:\n        # for the LAN\n        routes: [192.168.50.0/24]\n", "      nas:\n        ip: \".10\"\n        # for the LAN\n        routes: [192.168.50.0/24]\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, err := ParseDoc([]byte("version: 1\nnodes:\n  nas: {ssh: nas}\nnetworks:\n  lab:\n    members:\n" + c.member))
			if err != nil {
				t.Fatal(err)
			}
			if err := d.SetMember("lab", "nas", mustAddr(t, ".10")); err != nil {
				t.Fatal(err)
			}
			if got := render(t, d); !strings.Contains(got, c.want) {
				t.Errorf("ip .10:\n%s", got)
			}
		})
	}
}
