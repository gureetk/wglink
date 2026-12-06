package engine

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/runner"
)

// CF-10: status without ping, handshakes read after the pings, --exit-code
// and one-member networks, a repeated --net, a link that isn't WireGuard,
// interfaces wg can't show or list, names wglink doesn't read, and a change
// that waits for its confirmation.

// handshakingPing stands for a ping whose packet makes WireGuard handshake
// but gets no reply, as through a peer that drops ICMP: the fake's next
// dump has a handshake at its clock's "now".
const handshakingPing = "#!/bin/sh\ncat \"$STUB/now\" > \"$STUB/handshake\"\nexit 1\n"

// TestStatusWithoutPing: a node without ping tests nothing. Before, its
// pings counted as pings without a reply, so an idle link between two
// such nodes was "down", --exit-code returned 2 and the dashboard showed
// a cross, while README lists ping as optional.
func TestStatusWithoutPing(t *testing.T) {
	cases := []struct {
		name             string
		agoA, agoB       int64
		noPingA, noPingB bool
		pingableA        bool // pve1 answers nas's ping
		state            LinkState
		note             string
	}{
		{"neither has ping, idle", 300, 400, true, true, false, LinkIdle, "last handshake 5m ago, not tested: no ping on pve1 or nas"},
		{"neither has ping, never", -1, -1, true, true, false, LinkIdle, "no handshake yet, not tested: no ping on pve1 or nas"},
		{"neither has ping, fresh", 30, -1, true, true, false, LinkOK, "handshake 30s ago"},
		{"one has ping, no reply", 300, 400, true, false, false, LinkDown, "last handshake 5m ago, no ping reply"},
		{"one has ping, a reply", 300, 400, true, false, true, LinkOK, "idle, ping 0.4 ms"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas")
			l.apply(labNet, Options{})
			l.clock("pve1", 1700000100, c.agoA)
			l.clock("nas", 1700000100, c.agoB)
			if c.noPingA {
				l.fakes["pve1"].Uninstall("ping")
			}
			if c.noPingB {
				l.fakes["nas"].Uninstall("ping")
			}
			if c.pingableA {
				l.fakes["nas"].WriteStub("pingable", "10.99.0.1\n")
			}
			r := l.status(labNet, StatusOptions{})
			if k := onlyLink(t, r); k.State != c.state || k.Note != c.note {
				t.Errorf("got %s %q, want %s %q", k.State, k.Note, c.state, c.note)
			}
			if c.state == LinkIdle && !strings.Contains(statusText(r), "1 link: 1 idle.") {
				t.Errorf("summary:\n%s", statusText(r))
			}
		})
	}
}

// TestStatusReadsHandshakesAfterThePings: a ping through an idle tunnel
// makes WireGuard handshake, and status counts that handshake. Before,
// the dump was read before the pings, so a link whose peer drops ICMP was
// "down" though the ping had just brought it up.
func TestStatusReadsHandshakesAfterThePings(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	l.clock("pve1", 1700000100, 600)
	l.clock("nas", 1700000100, 600)
	l.fakes["pve1"].SetTool("ping", handshakingPing)
	l.fakes["nas"].SetTool("ping", handshakingPing)
	k := onlyLink(t, l.status(labNet, StatusOptions{}))
	if k.State != LinkOK || k.Note != "handshake 0s ago, no ping reply" {
		t.Errorf("got %s %q", k.State, k.Note)
	}
}

// loggedPing answers as the fake's ping does, and logs each ping.
const loggedPing = "#!/bin/sh\nfor ip; do :; done\necho \"ping $ip\" >> \"$STUB/log\"\ngrep -qx \"$ip\" \"$STUB/pingable\" 2>/dev/null || exit 1\necho \"64 bytes from $ip: icmp_seq=1 ttl=64 time=0.42 ms\"\n"

// pingLab is a lab of pve1, nas and pi with inv applied, whose pings are
// logged and answered, and whose handshakes are 10 minutes old.
func pingLab(t *testing.T, inv string) *lab {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(inv, Options{})
	for _, name := range []string{"pve1", "nas", "pi"} {
		l.clock(name, 1700000100, 600)
		l.fakes[name].SetTool("ping", loggedPing)
		l.fakes[name].WriteStub("pingable", "10.99.0.1\n10.99.0.2\n10.99.0.3\n")
		l.fakes[name].WriteStub("log", "")
	}
	return l
}

// asked is what status asked of a node: the addresses it pinged, sorted,
// and how many times it read wg-lab.
type asked struct {
	pinged []string
	reads  int
}

// checkAsked checks what status asked of each node, and that every link of
// r is ok after a ping, if r isn't nil.
func (l *lab) checkAsked(t *testing.T, r *Report, want map[string]asked) {
	t.Helper()
	if r != nil {
		for _, k := range r.Networks[0].Links {
			if k.State != LinkOK || k.Note != "idle, ping 0.4 ms" {
				t.Errorf("%s <-> %s: %s %q", k.A, k.B, k.State, k.Note)
			}
		}
	}
	for name, w := range want {
		var got asked
		for line := range strings.Lines(l.fakes[name].Log()) {
			if a, ok := strings.CutPrefix(strings.TrimSpace(line), "ping "); ok {
				got.pinged = append(got.pinged, a)
			}
			if strings.TrimSpace(line) == "wg show wg-lab dump" {
				got.reads++
			}
		}
		slices.Sort(got.pinged)
		if !slices.Equal(got.pinged, w.pinged) || got.reads != w.reads {
			t.Errorf("%s: pinged %v, read %d times; want %v, %d", name, got.pinged, got.reads, w.pinged, w.reads)
		}
	}
}

// TestStatusPingsEachLinkFromOneEnd: each link is pinged from one end.
// Before, both ends pinged at once; through an idle tunnel both then start
// a handshake, the two cross and WireGuard drops both, so a link that
// works read "down, no handshake yet, no ping reply" (seen with the real
// tools in TestStatusWithRealTools, 3 runs in 15).
func TestStatusPingsEachLinkFromOneEnd(t *testing.T) {
	t.Run("mesh", func(t *testing.T) {
		l := pingLab(t, threeNet)
		l.checkAsked(t, l.status(threeNet, StatusOptions{}), map[string]asked{
			"pve1": {[]string{"10.99.0.2", "10.99.0.3"}, 1},
			"nas":  {[]string{"10.99.0.3"}, 1},
			"pi":   {nil, 1},
		})
	})
	t.Run("an address not recorded", func(t *testing.T) {
		// The state file has pi's address outside the subnet, which
		// loading it drops: nobody pings pi, and pi pings the others.
		l := pingLab(t, threeNet)
		st := loadsClean(t, l.dir, "apply")
		st.Networks["lab"].Members["pi"].IP = netip.MustParseAddr("10.50.0.3")
		saveUnchecked(t, l.dir, st)
		l.status(threeNet, StatusOptions{})
		l.checkAsked(t, nil, map[string]asked{
			"pve1": {[]string{"10.99.0.2"}, 1},
			"nas":  {nil, 1},
			"pi":   {[]string{"10.99.0.1", "10.99.0.2"}, 1},
		})
	})
	t.Run("hub", func(t *testing.T) {
		// The spokes have no link between them to ping.
		l := pingLab(t, hubNet)
		l.checkAsked(t, l.status(hubNet, StatusOptions{}), map[string]asked{
			"pve1": {[]string{"10.99.0.2", "10.99.0.3"}, 1},
			"nas":  {nil, 1},
			"pi":   {nil, 1},
		})
	})
}

// countingRunner counts the commands run through it.
type countingRunner struct {
	runner.Runner
	n *atomic.Int32
}

func (c countingRunner) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	c.n.Add(1)
	return c.Runner.Run(ctx, argv, stdin)
}

// TestStatusAsksAnUnreachableNodeOnce: a node that couldn't be reached
// isn't asked to ping in the second round, which would wait for it again.
func TestStatusAsksAnUnreachableNodeOnce(t *testing.T) {
	l := pingLab(t, threeNet)
	l.fakes["pve1"].Fail("ssh: connect to host pve1 port 22: Connection timed out")
	l.fakes["nas"].Fail("ssh: connect to host nas port 22: Connection timed out")
	s := l.session(threeNet)
	tries := map[string]*atomic.Int32{"pve1": {}, "nas": {}, "pi": {}}
	s.newRunner = func(n *config.Node) (runner.Runner, error) {
		return countingRunner{l.fakes[n.Name].Runner(), tries[n.Name]}, nil
	}
	r, err := s.Status(ctx, StatusOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]int32{"pve1": 1, "nas": 1, "pi": 2} {
		if got := tries[name].Load(); got != want {
			t.Errorf("%s asked %d times, want %d", name, got, want)
		}
	}
	// pi pings both in the second round.
	for _, k := range r.Networks[0].Links {
		want := "idle, ping 0.4 ms"
		if k.B != "pi" {
			want = "can't reach either end"
		}
		if k.Note != want {
			t.Errorf("%s <-> %s: %s %q, want %q", k.A, k.B, k.State, k.Note, want)
		}
	}
}

// onceRunner answers the first command run through it, and fails the rest
// as an ssh that can't connect.
type onceRunner struct {
	runner.Runner
	n *atomic.Int32
}

func (o onceRunner) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	if o.n.Add(1) > 1 {
		return nil, errors.New("ssh: connect to host nas port 22: Connection timed out")
	}
	return o.Runner.Run(ctx, argv, stdin)
}

// TestStatusSaysWhenTheSecondRoundCantReachANode: a node that answered
// the first round and can't be reached for the second leaves the links it
// was to ping saying so. Before, such a link read as not pinged, without
// a word why (Stage 5 sign-off, optional suggestion 6).
func TestStatusSaysWhenTheSecondRoundCantReachANode(t *testing.T) {
	statusLosingNas := func(l *lab, inv string) *Report {
		s := l.session(inv)
		s.newRunner = func(n *config.Node) (runner.Runner, error) {
			if n.Name == "nas" {
				return onceRunner{l.fakes[n.Name].Runner(), &atomic.Int32{}}, nil
			}
			return l.fakes[n.Name].Runner(), nil
		}
		r, err := s.Status(ctx, StatusOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	t.Run("first end unreachable", func(t *testing.T) {
		// pve1 can't be reached; nas and pi are to ping it in the second
		// round, and nas can't be reached then.
		l := pingLab(t, threeNet)
		l.fakes["pve1"].Fail("ssh: connect to host pve1 port 22: Connection refused")
		r := statusLosingNas(l, threeNet)
		want := map[string]string{
			"pve1 nas": "idle last handshake 10m ago, not tested: nas couldn't be reached again",
			"pve1 pi":  "ok idle, ping 0.4 ms",
			"nas pi":   "ok idle, ping 0.4 ms", // nas pinged pi in the first round
		}
		for _, k := range r.Networks[0].Links {
			if got := string(k.State) + " " + k.Note; got != want[k.A+" "+k.B] {
				t.Errorf("%s <-> %s: %q, want %q", k.A, k.B, got, want[k.A+" "+k.B])
			}
		}
		if r.AllOK() {
			t.Error("AllOK")
		}
	})
	t.Run("first end gets no reply", func(t *testing.T) {
		l := pingLab(t, labNet)
		l.fakes["pve1"].WriteStub("pingable", "")
		k := onlyLink(t, statusLosingNas(l, labNet))
		if k.State != LinkDown || k.Note != "last handshake 10m ago, no ping reply, and nas couldn't be reached again" {
			t.Errorf("link: %s %q", k.State, k.Note)
		}
	})
	t.Run("first end without ping", func(t *testing.T) {
		l := pingLab(t, labNet)
		l.fakes["pve1"].Uninstall("ping")
		k := onlyLink(t, statusLosingNas(l, labNet))
		if k.State != LinkIdle || k.Note != "last handshake 10m ago, not tested: no ping on pve1, and nas couldn't be reached again" {
			t.Errorf("link: %s %q", k.State, k.Note)
		}
	})
}

// TestStatusPingsFromTheOtherEnd: the other end pings a link if the first
// can't: it can't be reached, has no ping, or got no reply. A node asked
// again is read again, and its first pings still count.
func TestStatusPingsFromTheOtherEnd(t *testing.T) {
	t.Run("first end gets no reply", func(t *testing.T) {
		// Only nas can start a handshake with pve1, as when nobody can
		// dial nas (endpoint none): pve1's ping gets no reply, nas's does,
		// and then the tunnel works both ways. Before (Stage 5 sign-off,
		// change 1), only pve1 pinged, and the link read "down".
		l := pingLab(t, threeNet)
		l.fakes["pve1"].WriteStub("pingable", "10.99.0.3\n")
		l.checkAsked(t, l.status(threeNet, StatusOptions{}), map[string]asked{
			"pve1": {[]string{"10.99.0.2", "10.99.0.3"}, 1},
			"nas":  {[]string{"10.99.0.1", "10.99.0.3"}, 2},
			"pi":   {nil, 1},
		})
	})
	t.Run("no reply either way", func(t *testing.T) {
		// Both ends ping, one after the other, and the link is down.
		l := pingLab(t, labNet)
		l.fakes["pve1"].WriteStub("pingable", "")
		l.fakes["nas"].WriteStub("pingable", "")
		r := l.status(labNet, StatusOptions{})
		if k := onlyLink(t, r); k.State != LinkDown || k.Note != "last handshake 10m ago, no ping reply" {
			t.Errorf("link: %s %q", k.State, k.Note)
		}
		l.checkAsked(t, nil, map[string]asked{
			"pve1": {[]string{"10.99.0.2"}, 1},
			"nas":  {[]string{"10.99.0.1"}, 2},
		})
	})
	t.Run("first end unreachable", func(t *testing.T) {
		l := pingLab(t, threeNet)
		l.fakes["pve1"].Fail("ssh: connect to host pve1 port 22: Connection refused")
		l.checkAsked(t, l.status(threeNet, StatusOptions{}), map[string]asked{
			"nas": {[]string{"10.99.0.1", "10.99.0.3"}, 2},
			"pi":  {[]string{"10.99.0.1"}, 2},
		})
	})
	t.Run("first end without ping", func(t *testing.T) {
		l := pingLab(t, threeNet)
		l.fakes["pve1"].Uninstall("ping")
		l.checkAsked(t, l.status(threeNet, StatusOptions{}), map[string]asked{
			"pve1": {nil, 1},
			"nas":  {[]string{"10.99.0.1", "10.99.0.3"}, 2},
			"pi":   {[]string{"10.99.0.1"}, 2},
		})
	})
	t.Run("first end manual", func(t *testing.T) {
		// The phone is first, and can't ping: the others ping it at once.
		inv := strings.Replace(base, "networks:\n", "  phone: {manual: {pubkey: '"+phoneKey+"'}, endpoint: none}\nnetworks:\n", 1) +
			"  lab: {members: [phone, pve1, nas]}\n"
		l := pingLab(t, inv)
		l.checkAsked(t, l.status(inv, StatusOptions{}), map[string]asked{
			"pve1": {[]string{"10.99.0.1", "10.99.0.3"}, 1},
			"nas":  {[]string{"10.99.0.1"}, 1},
		})
	})
}

// TestStatusExitCodeCountsNodes: --exit-code (AllOK) fails when a node
// couldn't be reached or a member's interface isn't up, not only when a
// link isn't ok. Before, a network of one member has no link, so its node
// could be unreachable or its interface down and AllOK held; and a node
// that couldn't be reached didn't count where its peer vouched for the
// link.
func TestStatusExitCodeCountsNodes(t *testing.T) {
	solo := base + "  solo: {members: [pve1]}\n"
	l := newLab(t, "pve1", "nas")
	if r := l.status(solo, StatusOptions{}); r.AllOK() || r.Networks[0].Members[0].State != MemberNew {
		t.Errorf("one member, not applied yet: AllOK true:\n%s", statusText(r))
	}
	l.apply(solo, Options{})
	if r := l.status(solo, StatusOptions{}); !r.AllOK() {
		t.Errorf("one member, up: AllOK false:\n%s", statusText(r))
	}
	l.fakes["pve1"].SetDown("wg-solo")
	if r := l.status(solo, StatusOptions{}); r.AllOK() {
		t.Errorf("one member, down: AllOK true:\n%s", statusText(r))
	}
	l.fakes["pve1"].SetUp("wg-solo", true)
	l.fakes["pve1"].Fail("ssh: connect to host pve1 port 22: Connection refused")
	r := l.status(solo, StatusOptions{})
	if r.AllOK() {
		t.Errorf("one member, unreachable: AllOK true:\n%s", statusText(r))
	}
	if !strings.Contains(statusText(r), "No links yet: a network needs two members. Couldn't reach pve1.") {
		t.Errorf("summary:\n%s", statusText(r))
	}

	// Two members: pve1 vouches for the link, nas can't be reached.
	l = newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	l.clock("pve1", 1700000100, 5)
	l.fakes["nas"].Fail("no route")
	r = l.status(labNet, StatusOptions{NoPing: true})
	if k := onlyLink(t, r); k.State != LinkOK {
		t.Errorf("link = %+v", k)
	}
	if r.AllOK() {
		t.Errorf("nas unreachable: AllOK true:\n%s", statusText(r))
	}

	// A manual member can't be asked, so it counts as its peers tell: its
	// link is ok, and AllOK holds.
	withManual := withPhone(phoneKey, "pve1, phone")
	l = newLab(t, "pve1", "nas")
	l.apply(withManual, Options{})
	if _, err := l.session(withManual).Export(ctx, "lab", "phone", taken); err != nil {
		t.Fatal(err)
	}
	l.apply(withManual, Options{})
	l.clock("pve1", 1700000100, 5)
	r = l.status(withManual, StatusOptions{NoPing: true})
	if m := r.Networks[0].Members[1]; m.State != MemberManual || onlyLink(t, r).State != LinkOK || !r.AllOK() {
		t.Errorf("a manual member whose link is ok: AllOK false:\n%s", statusText(r))
	}
}

// TestStatusShowsANetworkOnce: "status --net lab --net lab" shows lab once.
func TestStatusShowsANetworkOnce(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	r := l.status(labNet, StatusOptions{Networks: []string{"lab", "lab"}, NoPing: true})
	if len(r.Networks) != 1 || strings.Count(statusText(r), "network lab") != 1 {
		t.Errorf("networks:\n%s", statusText(r))
	}
}

// TestStatusOfALinkThatIsntWireGuard: a link that wg doesn't list, under
// the network's interface name, isn't the member's WireGuard interface.
// Before, status.sh reported any link of that name as up, so the member
// was "up" and the link "down", with "nas doesn't list pve1 as a peer;
// run wglink apply", which apply refuses to do.
func TestStatusOfALinkThatIsntWireGuard(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	l.clock("pve1", 1700000100, 5)
	l.fakes["nas"].SetLink("wg-lab", "veth")
	r := l.status(labNet, StatusOptions{NoPing: true})
	if k := onlyLink(t, r); k.State != LinkMissing || k.Note != "wg-lab on nas is a link that isn't WireGuard" {
		t.Errorf("link: %s %q", k.State, k.Note)
	}
	if m := r.Networks[0].Members[1]; m.State != MemberDown || m.Note != "wg-lab there is a link that isn't WireGuard" {
		t.Errorf("nas = %+v", m)
	}
	if out := statusText(r); !strings.Contains(out, "  nas   10.99.0.2       down, wg-lab there is a link that isn't WireGuard\n") {
		t.Errorf("output:\n%s", out)
	}
	if r.AllOK() {
		t.Error("AllOK")
	}
}

// TestStatusWhenWgCantShowTheInterface: where wg can't list its
// interfaces (Ubuntu 26.04's AppArmor profile with a /run/wireguard) and
// can't show the network's interface by name either, nothing is known of
// that end's peers: the other end judges the link, or it is unknown.
// Before, the failed dump read as an interface without peers: "nas
// doesn't list pve1 as a peer; run wglink apply".
func TestStatusWhenWgCantShowTheInterface(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	l.clock("pve1", 1700000100, 5)
	nas := l.fakes["nas"]
	nas.WriteStub("cant-list", "")
	nas.SetLink("wg-lab", "tun") // wg can't tell its kind, and can't show it
	r := l.status(labNet, StatusOptions{NoPing: true})
	if k := onlyLink(t, r); k.State != LinkOK || k.Note != "handshake 5s ago" {
		t.Errorf("link: %s %q", k.State, k.Note)
	}
	if m := r.Networks[0].Members[1]; m.State != MemberUp || m.Note != "wg can't show wg-lab there" {
		t.Errorf("nas = %+v", m)
	}
	l.fakes["pve1"].Fail("no route")
	r = l.status(labNet, StatusOptions{NoPing: true})
	if k := onlyLink(t, r); k.State != LinkUnknown || k.Note != "can't reach pve1, and wg can't show wg-lab on nas" {
		t.Errorf("link: %s %q", k.State, k.Note)
	}
}

// TestStatusSaysAChangeWaitsForItsConfirmation: status shows a change an
// apply made and couldn't confirm, as plan does: while its timer runs,
// and once the timer is gone (Stage 2 sign-off, optional suggestion 8).
func TestStatusSaysAChangeWaitsForItsConfirmation(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(nasFirst, Options{})
	l.lose("pve1")
	if err := l.applyErr(nasFirst25, Options{}); err == nil {
		t.Fatal("apply confirmed the change")
	}
	l.reach("pve1")

	r := l.status(nasFirst25, StatusOptions{NoPing: true})
	m := r.Networks[0].Members
	if m[0].Pending != node.NotPending || m[1].Node != "pve1" || m[1].Pending != node.PendingArmed {
		t.Errorf("members: %+v %+v", m[0], m[1])
	}
	out := statusText(r)
	for _, want := range []string{
		"  pve1  10.99.0.2       up, a change waits for its confirmation\n",
		" A change to pve1's wg-lab waits for its confirmation: wglink apply settles it, or the node's timer undoes it.\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	l.fakes["pve1"].LoseTimer("wg-lab")
	out = statusText(l.status(nasFirst25, StatusOptions{NoPing: true}))
	for _, want := range []string{
		"  pve1  10.99.0.2       up, a change wasn't confirmed, and no timer will undo it\n",
		" A change to pve1's wg-lab wasn't confirmed, and no timer will undo it: wglink apply settles it.\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	// An apply settles it, and status says nothing more about it.
	l.apply(nasFirst25, Options{})
	if out := statusText(l.status(nasFirst25, StatusOptions{NoPing: true})); strings.Contains(out, "confirm") {
		t.Errorf("after the apply:\n%s", out)
	}
}

// localStatus is LocalStatus on one of the lab's nodes.
func (l *lab) localStatus(name string, ping bool) *LocalReport {
	l.t.Helper()
	nd, err := l.session(labNet).Node(name)
	if err != nil {
		l.t.Fatal(err)
	}
	lr, err := LocalStatus(ctx, nd, ping)
	if err != nil {
		l.t.Fatal(err)
	}
	return lr
}

func localText(lr *LocalReport) string {
	var b strings.Builder
	WriteLocalStatus(&b, lr, Style{})
	return b.String()
}

// someoneElses is a dump of an interface wglink didn't write, with one
// peer at 10.8.0.1.
const someoneElses = "priv00000000000000000000000000000000000009A=\tpub000000000000000000000000000000000000009A=\t51000\toff\n" +
	"peerkeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t(none)\t203.0.113.5:51820\t10.8.0.0/24,10.8.0.1/32\t1700000090\t10\t20\t25\n"

// TestLocalStatusSkipsNamesItDoesntRead: an interface whose name wglink
// wouldn't read, such as "wg@x" or "*", is listed as not read, and the
// rest are shown. Before, the ping through "wg@x" was refused and status
// --local stopped with "invalid ping target"; and "*" was taken as a
// pattern on the node, so the files in the script's directory were
// reported as interfaces.
func TestLocalStatusSkipsNamesItDoesntRead(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	f := l.fakes["pve1"]
	l.clock("pve1", 1700000100, 5)
	for _, name := range []string{"wg@x", "*"} {
		f.SetUp(name, false)
		f.WriteStub("dump."+name, someoneElses)
	}
	lr := l.localStatus("pve1", true)
	var names []string
	for _, r := range lr.Ifaces {
		names = append(names, r.Name)
		switch r.Name {
		case "wg-lab":
			if !r.Up || r.Note != "" || len(r.Peers) != 1 || r.Peers[0].State != LinkOK {
				t.Errorf("wg-lab = %+v", r)
			}
		case "*", "wg@x":
			if !r.Skipped || r.Up || len(r.Peers) != 0 || !strings.HasPrefix(r.Note, "not read: ") {
				t.Errorf("%s = %+v", r.Name, r)
			}
		}
	}
	if strings.Join(names, " ") != "* wg-lab wg@x" {
		t.Errorf("interfaces: %q", names)
	}
	out := localText(lr)
	if !strings.Contains(out, "interface wg@x   not read: wglink reads only names of letters, digits and _=+.-, not starting with -\n") ||
		!strings.Contains(out, "2 interfaces not read. The peer is ok.") {
		t.Errorf("output:\n%s", out)
	}
	if LocalOK(lr) {
		t.Error("LocalOK with interfaces not read")
	}
}

// TestLocalStatusWithoutPing: on a machine without ping, status --local
// tests nothing, and says so. Before, every peer without a recent
// handshake was "down".
func TestLocalStatusWithoutPing(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	l.clock("pve1", 1700000100, 400)
	l.fakes["pve1"].Uninstall("ping")
	lr := l.localStatus("pve1", true)
	if p := lr.Ifaces[0].Peers[0]; p.State != LinkIdle || p.Note != "last handshake 6m ago, not tested: no ping here" {
		t.Errorf("nas: %s %q", p.State, p.Note)
	}
	// --no-ping says nothing of ping.
	lr = l.localStatus("pve1", false)
	if p := lr.Ifaces[0].Peers[0]; p.State != LinkIdle || p.Note != "last handshake 6m ago" {
		t.Errorf("nas with --no-ping: %s %q", p.State, p.Note)
	}
}

// TestLocalStatusReadsHandshakesAfterThePings: as TestStatusReadsHandshakes
// AfterThePings, for status --local, which asks the node twice: the
// interfaces it pings through are read again after the pings.
func TestLocalStatusReadsHandshakesAfterThePings(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	l.clock("pve1", 1700000100, 600)
	l.fakes["pve1"].SetTool("ping", handshakingPing)
	lr := l.localStatus("pve1", true)
	if p := lr.Ifaces[0].Peers[0]; p.State != LinkOK || p.Note != "handshake 0s ago, no ping reply" {
		t.Errorf("nas: %s %q", p.State, p.Note)
	}
}

// TestLocalStatusWhenWgCantList: where wg can't list its interfaces,
// status --local shows the configs wglink wrote and says the list is
// incomplete. Before, it said nothing, and someone else's interfaces were
// left out without a word.
func TestLocalStatusWhenWgCantList(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	f := l.fakes["pve1"]
	f.SetUp("wg0", false)
	f.WriteStub("dump.wg0", someoneElses)
	f.WriteStub("cant-list", "")
	l.clock("pve1", 1700000100, 5) // nas is ok, so only the list fails LocalOK
	lr := l.localStatus("pve1", false)
	if !lr.ListFailed || len(lr.Ifaces) != 1 || lr.Ifaces[0].Name != "wg-lab" || !lr.Ifaces[0].Up || lr.Ifaces[0].Peers[0].State != LinkOK {
		t.Errorf("report: %+v", lr)
	}
	if out := localText(lr); !strings.HasSuffix(out, " wg couldn't list this machine's WireGuard interfaces, so only those wglink wrote configs for are shown.\n") {
		t.Errorf("output:\n%s", out)
	}
	if LocalOK(lr) {
		t.Error("LocalOK with an incomplete list")
	}
}

// TestLocalStatusOfALinkThatIsntWireGuard: a config wglink wrote whose
// interface name is now a link wg doesn't list is shown as such, not as
// an interface that is up without peers.
func TestLocalStatusOfALinkThatIsntWireGuard(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	l.fakes["pve1"].SetLink("wg-lab", "veth")
	lr := l.localStatus("pve1", true)
	r := lr.Ifaces[0]
	if r.Up || r.Note != "a link that isn't WireGuard" || len(r.Peers) != 0 {
		t.Errorf("wg-lab = %+v", r)
	}
	if out := localText(lr); !strings.Contains(out, "interface wg-lab   network lab   10.99.0.1/24   udp/51820   a link that isn't WireGuard\n") ||
		!strings.Contains(out, "1 interface is down.") || strings.Contains(out, "no peers") {
		t.Errorf("output:\n%s", out)
	}
	if LocalOK(lr) {
		t.Error("LocalOK with a link that isn't WireGuard")
	}
}

// TestLocalStatusWhenWgCantShowAnInterface: status --local --exit-code
// fails for an interface wg can't show, which is up but whose peers
// nobody knows, also where wg's list didn't fail.
func TestLocalStatusWhenWgCantShowAnInterface(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	f := l.fakes["pve1"]
	f.WriteStub("cant-list", "")
	f.SetLink("wg-lab", "tun") // wg can't tell its kind, and can't show it
	lr := l.localStatus("pve1", false)
	if r := lr.Ifaces[0]; !r.Up || r.Note != "wg can't show it" || len(r.Peers) != 0 {
		t.Errorf("wg-lab = %+v", r)
	}
	if LocalOK(lr) {
		t.Error("LocalOK with an interface wg can't show")
	}
	// The fake's wg can show what it lists; a real one can fail on one
	// interface alone, as when it goes while wg lists the others.
	lr.ListFailed = false
	if LocalOK(lr) {
		t.Error("LocalOK with an interface wg can't show, the list complete")
	}
}

// TestLocalStatusSaysAChangeWaitsForItsConfirmation: status --local shows
// a change waiting for its confirmation too.
func TestLocalStatusSaysAChangeWaitsForItsConfirmation(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(nasFirst, Options{})
	l.lose("pve1")
	if err := l.applyErr(nasFirst25, Options{}); err == nil {
		t.Fatal("apply confirmed the change")
	}
	l.reach("pve1")
	lr := l.localStatus("pve1", false)
	if r := lr.Ifaces[0]; r.Pending != node.PendingArmed || !strings.Contains(localText(lr), "udp/51820   a change waits for its confirmation\n") {
		t.Errorf("wg-lab = %+v\n%s", r, localText(lr))
	}
}
