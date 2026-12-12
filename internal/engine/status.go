package engine

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/ipam"
	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/sanitize"
	"github.com/gureetk/wglink/internal/state"
	"github.com/gureetk/wglink/internal/wgconf"
)

// WireGuard re-handshakes about every two minutes while packets flow, so a
// handshake this recent means the link carried traffic just now.
const freshHandshake = 3 * time.Minute

// Never is the handshake age of peers that haven't completed one.
const Never time.Duration = -1

// LinkState sums up traffic between two peers.
type LinkState string

const (
	LinkOK      LinkState = "ok"      // a recent handshake or a ping reply
	LinkIdle    LinkState = "idle"    // no recent handshake, and no ping to check
	LinkDown    LinkState = "down"    // nothing gets through
	LinkMissing LinkState = "missing" // an end isn't set up, or its interface is down
	LinkUnknown LinkState = "unknown" // neither end could be reached
)

// MemberState is how a member's interface looks.
type MemberState string

const (
	MemberUp          MemberState = "up"
	MemberDown        MemberState = "down"   // the interface is down or gone
	MemberNew         MemberState = "new"    // not applied yet
	MemberManual      MemberState = "manual" // wglink can't ask it; its peers tell
	MemberUnreachable MemberState = "unreachable"
)

// Health is what's known about traffic with one peer.
type Health struct {
	State     LinkState
	Handshake time.Duration // age of the latest handshake; Never if none
	RX, TX    uint64        // bytes received from and sent to the peer
	RTT       time.Duration // ping round trip; zero without a reply
	Note      string
}

// Report is the live state of an inventory's networks.
type Report struct {
	Networks []*NetReport
	Errors   map[string]error // nodes that couldn't be reached
}

// NetReport is one network's members and the link between each pair.
type NetReport struct {
	Name    string
	Iface   string
	Subnet  netip.Prefix // zero until applied
	Subnet6 netip.Prefix // zero without IPv6
	Port    uint16
	Members []*MemberReport
	Links   []*Link
}

// MemberReport is one member's interface.
type MemberReport struct {
	Node  string
	Addr  netip.Addr
	Addr6 netip.Addr // zero without IPv6
	State MemberState
	Drift bool // its config changed since the last apply
	// Pending: a change an apply made there and couldn't confirm, which
	// the node's timer undoes unless an apply settles it first (armed),
	// or which nothing will undo (stale).
	Pending node.Pending
	Note    string // what else is known, such as a link that isn't WireGuard
	// ForwardingOff: the address families ("ipv4", "ipv6") that its config
	// forwards, as a hub's, and that its interface, up, doesn't, as after a
	// start that wglink didn't make; apply turns them on.
	ForwardingOff []string
	forwards      int // how many families its config forwards
}

// Link is the tunnel between members A and B, with traffic as A counts it.
type Link struct {
	A, B string
	Health
}

// StatusOptions narrow Status.
type StatusOptions struct {
	Networks []string // all when empty
	NoPing   bool
}

// Status asks every member for its live WireGuard state, pings each link
// through the tunnel from one end and sums up every pair.
func (s *Session) Status(ctx context.Context, opts StatusOptions) (*Report, error) {
	names := opts.Networks
	if len(names) == 0 {
		names = s.Inv.NetworkNames()
	}
	var nets []*config.Network
	for i, name := range names {
		n, ok := s.Inv.Networks[name]
		if !ok {
			return nil, fmt.Errorf("no network named %s", name)
		}
		if slices.Contains(names[:i], name) {
			continue // "--net lab --net lab" shows lab once
		}
		nets = append(nets, n)
	}

	ifaces := map[string][]string{}
	pings := map[string][]node.PingTarget{}
	var spares []sparePing
	for _, n := range nets {
		iface := s.liveIface(n)
		for _, m := range n.Members {
			if !s.manual(m.Name) {
				ifaces[m.Name] = append(ifaces[m.Name], iface)
			}
		}
		if opts.NoPing {
			continue
		}
		// Each link is pinged from one end. Pings from both at once
		// make both ends start a handshake, and the two cross: WireGuard
		// keeps one handshake per peer, so each end drops the answer to
		// its own, both pings go unanswered and a link that works reads
		// "down" (WireGuard tries again 5 s later). The other end pings
		// in a second round, after the first end's pings are done, if the
		// first isn't reached, has no ping or got no reply: where only one
		// end can start a handshake, as with a member nobody can dial
		// (endpoint none) or a port forward missing on one side, only that
		// end's ping gets through.
		for i, a := range n.Members {
			for _, b := range n.Members[i+1:] {
				if !n.Linked(a.Name, b.Name) {
					continue
				}
				var ends []sparePing
				for _, e := range [][2]string{{a.Name, b.Name}, {b.Name, a.Name}} {
					if r := s.recorded(n.Name, e[1]); !s.manual(e[0]) && r != nil && r.IP.IsValid() {
						ends = append(ends, sparePing{from: e[0], to: node.PingTarget{Iface: iface, Addr: r.IP}})
					}
				}
				if len(ends) > 0 {
					pings[ends[0].from] = append(pings[ends[0].from], ends[0].to)
				}
				if len(ends) > 1 {
					ends[1].first, ends[1].firstTo = ends[0].from, ends[0].to
					spares = append(spares, ends[1])
				}
			}
		}
	}
	var mu sync.Mutex
	got := map[string]*node.Status{}
	ask := func(pings map[string][]node.PingTarget) func(context.Context, string) error {
		return func(ctx context.Context, name string) error {
			nd, err := s.Node(name)
			if err != nil {
				return err
			}
			st, err := nd.Status(ctx, ifaces[name], pings[name])
			if err != nil {
				return err
			}
			mu.Lock()
			defer mu.Unlock()
			if old := got[name]; old != nil {
				// A second round: its dumps are the newer, and the
				// first round's pings still count.
				for t, p := range old.Pings {
					st.Pings[t] = p
				}
			}
			got[name] = st
			return nil
		}
	}
	errs := s.each(ctx, slices.Sorted(maps.Keys(ifaces)), ask(pings))
	again := map[string][]node.PingTarget{}
	for _, sp := range spares {
		first := got[sp.first]
		if got[sp.from] != nil && (first == nil || first.NoPing || !first.Pings[sp.firstTo].OK) {
			again[sp.from] = append(again[sp.from], sp.to)
		}
	}
	// A node that can't be reached the second time keeps what it said
	// the first time, and the links it was to ping say why they weren't.
	lost := map[string][]node.PingTarget{}
	for name := range s.each(ctx, slices.Sorted(maps.Keys(again)), ask(again)) {
		lost[name] = again[name]
	}

	r := &Report{Errors: errs}
	for _, n := range nets {
		r.Networks = append(r.Networks, s.netReport(n, got, errs, lost))
	}
	return r, nil
}

// sparePing is a ping from the end of a link that pings only if the other
// end, first, couldn't, or got no reply to its ping at firstTo.
type sparePing struct {
	from, first string
	to, firstTo node.PingTarget
}

// liveIface is the interface name last applied, which is what's running.
func (s *Session) liveIface(n *config.Network) string {
	if sn := s.State.Networks[n.Name]; sn != nil && sn.Iface != "" {
		return sn.Iface
	}
	return n.IfaceName()
}

// recorded returns what the last apply recorded for a member, or nil.
func (s *Session) recorded(network, member string) *state.Member {
	if sn := s.State.Networks[network]; sn != nil {
		return sn.Members[member]
	}
	return nil
}

func (s *Session) netReport(n *config.Network, got map[string]*node.Status, errs map[string]error, lost map[string][]node.PingTarget) *NetReport {
	nr := &NetReport{Name: n.Name, Iface: s.liveIface(n)}
	if sn := s.State.Networks[n.Name]; sn != nil {
		nr.Subnet, nr.Subnet6, nr.Port = sn.Subnet, sn.Subnet6, sn.Port
	}
	views := map[string]*view{}
	for _, m := range n.Members {
		v := &view{name: m.Name, rec: s.recorded(n.Name, m.Name), err: errs[m.Name], manual: s.manual(m.Name), lost: lost[m.Name]}
		if st := got[m.Name]; st != nil {
			v.now, v.iface, v.pings, v.noPing = st.Now, st.Ifaces[nr.Iface], st.Pings, st.NoPing
		}
		views[m.Name] = v
		mr := v.member(nr.Iface)
		if nr.Subnet6.IsValid() && mr.Addr.IsValid() {
			mr.Addr6, _ = ipam.Addr6(nr.Subnet, nr.Subnet6, mr.Addr)
		}
		nr.Members = append(nr.Members, mr)
	}
	for i, a := range n.Members {
		for _, b := range n.Members[i+1:] {
			if n.Linked(a.Name, b.Name) {
				nr.Links = append(nr.Links, link(nr.Iface, views[a.Name], views[b.Name]))
			}
		}
	}
	return nr
}

// view is one member's side of a network: what was applied there and what
// it reports now.
type view struct {
	name   string
	rec    *state.Member // nil until applied
	err    error         // set if it couldn't be reached
	manual bool          // wglink can't ask it
	now    time.Time     // its clock
	iface  *node.IfaceStatus
	pings  map[node.PingTarget]node.Ping
	noPing bool // it has no ping, so it tested nothing
	// lost: the pings it was asked for in the second round, when it
	// couldn't be reached again.
	lost []node.PingTarget
}

func (v *view) applied() bool { return v.rec != nil && v.rec.PubKey != "" }
func (v *view) up() bool      { return v.err == nil && v.iface != nil && v.iface.Up }

// asked reports whether the node itself reported its state.
func (v *view) asked() bool { return v.err == nil && !v.manual }

// read reports whether the node reported its interface's peers: it was
// asked, and wg could show the interface.
func (v *view) read() bool { return v.asked() && (v.iface == nil || !v.iface.Unread) }

func (v *view) member(iface string) *MemberReport {
	m := &MemberReport{Node: v.name}
	if v.rec != nil {
		m.Addr = v.rec.IP
	}
	switch {
	case v.manual:
		m.State = MemberManual
		return m
	case v.err != nil:
		m.State = MemberUnreachable
	case !v.applied():
		m.State = MemberNew
	case v.up():
		m.State = MemberUp
	default:
		m.State = MemberDown
	}
	if v.err != nil || v.iface == nil {
		return m
	}
	switch {
	case v.iface.Other:
		m.Note = iface + " there is a link that isn't WireGuard"
	case v.iface.Unread:
		m.Note = "wg can't show " + iface + " there"
	}
	m.Pending = v.iface.Pending
	// A change that waits for its confirmation is an apply's, not an
	// edit on the node, as plan has it too.
	if v.rec != nil && v.rec.Applied != "" && m.Pending == node.NotPending {
		m.Drift = wgconf.Hash(v.iface.Config) != v.rec.Applied
	}
	// Its own config says whether it is a hub, as it did for the write
	// that set it up.
	if m.State == MemberUp && len(v.iface.Forwarding) > 0 {
		if i, err := wgconf.Parse(v.iface.Config); err == nil {
			m.ForwardingOff, m.forwards = forwardingOff(i, v.iface.Forwarding)
		}
	}
	return m
}

// peer finds other among v's peers by the key recorded for it.
func (v *view) peer(other *view) *node.PeerStatus {
	if v.iface == nil || !other.applied() {
		return nil
	}
	for i := range v.iface.Peers {
		if v.iface.Peers[i].PublicKey == other.rec.PubKey {
			return &v.iface.Peers[i]
		}
	}
	return nil
}

// link sums up the tunnel between a and b from whatever each end reports.
// One reachable end is enough to tell.
func link(iface string, a, b *view) *Link {
	l := &Link{A: a.name, B: b.name, Health: Health{Handshake: Never}}
	ends := []struct{ v, other *view }{{a, b}, {b, a}}
	for _, e := range ends {
		switch {
		case e.v.applied():
		case e.v.manual:
			l.State, l.Note = LinkMissing, e.v.name+" isn't exported yet; run wglink export"
			return l
		default:
			l.State, l.Note = LinkMissing, e.v.name+" isn't set up yet; run wglink apply"
			return l
		}
	}
	switch {
	case a.manual && b.manual:
		l.State, l.Note = LinkUnknown, "both ends are manual nodes"
		return l
	case !a.asked() && !b.asked():
		l.State, l.Note = LinkUnknown, "can't reach either end"
		return l
	case !a.read() && !b.read():
		var why []string
		for _, e := range ends {
			switch {
			case e.v.err != nil:
				why = append(why, "can't reach "+e.v.name)
			case e.v.asked():
				why = append(why, "wg can't show "+iface+" on "+e.v.name)
			}
		}
		l.State, l.Note = LinkUnknown, strings.Join(why, ", and ")
		return l
	}
	seen := map[*view]*node.PeerStatus{}
	for _, e := range ends {
		if !e.v.read() {
			continue
		}
		if e.v.iface != nil && e.v.iface.Other {
			l.State, l.Note = LinkMissing, iface+" on "+e.v.name+" is a link that isn't WireGuard"
			return l
		}
		if !e.v.up() {
			l.State, l.Note = LinkMissing, iface+" is down on "+e.v.name
			return l
		}
		p := e.v.peer(e.other)
		if p == nil {
			l.State, l.Note = LinkDown, fmt.Sprintf("%s doesn't list %s as a peer; run wglink apply", e.v.name, e.other.name)
			return l
		}
		seen[e.v] = p
		if age := handshakeAge(e.v.now, p.Handshake); age != Never && (l.Handshake == Never || age < l.Handshake) {
			l.Handshake = age
		}
	}
	if p := seen[a]; p != nil {
		l.RX, l.TX = p.RX, p.TX
	} else if p := seen[b]; p != nil {
		l.RX, l.TX = p.TX, p.RX
	}
	pinged, replied := false, false
	var noPing, lost []string
	for _, e := range ends {
		if e.v.asked() && e.v.noPing {
			noPing = append(noPing, e.v.name)
		}
		target := node.PingTarget{Iface: iface, Addr: e.other.rec.IP}
		if p, ok := e.v.pings[target]; ok {
			pinged = true
			if p.OK && (!replied || p.RTT < l.RTT) {
				replied, l.RTT = true, p.RTT
			}
		}
		if slices.Contains(e.v.lost, target) {
			lost = append(lost, e.v.name+" couldn't be reached again")
		}
	}
	var untested []string
	if len(noPing) > 0 {
		untested = append(untested, "no ping on "+strings.Join(noPing, " or "))
	}
	untested = append(untested, lost...)
	l.State, l.Note = judge(l.Handshake, pinged, replied, l.RTT, strings.Join(untested, ", and "))
	if l.State == LinkDown && len(lost) > 0 {
		// The first end's ping got no reply, and the other end, asked
		// to ping it back, couldn't be reached.
		l.Note += ", and " + strings.Join(lost, ", and ")
	}
	return l
}

// handshakeAge measures a handshake against the clock of the node that saw it.
func handshakeAge(now, hs time.Time) time.Duration {
	if hs.IsZero() {
		return Never
	}
	if now.IsZero() {
		now = time.Now()
	}
	return max(0, now.Sub(hs))
}

// judge rates a link from its latest handshake and any ping through it.
// untested says why a link that wasn't pinged couldn't be, such as "no
// ping on pve1"; "" if pings weren't asked for.
func judge(age time.Duration, pinged, replied bool, rtt time.Duration, untested string) (LinkState, string) {
	fresh := age != Never && age < freshHandshake
	hs := "no handshake yet"
	switch {
	case fresh:
		hs = "handshake " + ago(age)
	case age != Never:
		hs = "last handshake " + ago(age)
	}
	switch {
	case fresh && replied:
		return LinkOK, hs + ", ping " + roundRTT(rtt)
	case fresh && pinged:
		return LinkOK, hs + ", no ping reply"
	case fresh:
		return LinkOK, hs
	case replied:
		return LinkOK, "idle, ping " + roundRTT(rtt)
	case pinged:
		return LinkDown, hs + ", no ping reply"
	case untested != "":
		// Not a ping without a reply: nothing was tested.
		return LinkIdle, hs + ", not tested: " + untested
	}
	return LinkIdle, hs
}

func ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

func roundRTT(d time.Duration) string {
	if d < 10*time.Millisecond {
		return fmt.Sprintf("%.1f ms", float64(d)/float64(time.Millisecond))
	}
	return fmt.Sprintf("%d ms", d.Milliseconds())
}

// LocalReport is one machine's WireGuard interfaces, for status without
// an inventory.
type LocalReport struct {
	Ifaces []*IfaceReport
	// ListFailed: wg couldn't list the machine's WireGuard interfaces, so
	// only those with a config wglink wrote are in Ifaces.
	ListFailed bool
}

// IfaceReport is one WireGuard interface on a machine, for status without
// an inventory.
type IfaceReport struct {
	Name      string
	Network   string // set when wglink wrote the config
	Up        bool
	Addresses []netip.Prefix
	Port      uint16
	Peers     []*PeerReport
	Pending   node.Pending // a change an apply made and couldn't confirm
	// Note says why the interface wasn't read, as for a name wglink
	// doesn't read or a link that isn't WireGuard.
	Note string
	// Skipped: a name wglink doesn't read; nothing about it is known.
	Skipped bool
}

// PeerReport is one peer of an interface.
type PeerReport struct {
	Name      string // from wglink's comment in the config; empty if unnamed
	PublicKey string
	Endpoint  string
	Addr      netip.Addr // the tunnel address pinged
	Health
}

// LocalStatus reports every WireGuard interface on nd's machine, and the
// configs wglink wrote there, without needing an inventory.
func LocalStatus(ctx context.Context, nd node.Node, ping bool) (*LocalReport, error) {
	st, err := nd.Status(ctx, node.AllInterfaces, nil)
	if err != nil {
		return nil, err
	}
	lr := &LocalReport{ListFailed: st.ListFailed}
	var targets []node.PingTarget
	var through []string // the interfaces pinged through, which are read again after the pings
	for _, name := range slices.Sorted(maps.Keys(st.Ifaces)) {
		is := st.Ifaces[name]
		r := &IfaceReport{Name: name, Up: is.Up, Port: is.ListenPort, Pending: is.Pending}
		switch {
		case is.Skipped:
			r.Skipped, r.Note = true, "not read: wglink reads only names of letters, digits and _=+.-, not starting with -"
		case is.Other:
			r.Note = "a link that isn't WireGuard"
		case is.Unread:
			r.Note = "wg can't show it"
		}
		lr.Ifaces = append(lr.Ifaces, r)
		if is.Skipped {
			continue
		}
		named := map[string]string{}
		if c, err := wgconf.Parse(is.Config); err == nil {
			r.Network, r.Addresses = c.Network, c.Addresses
			if r.Port == 0 {
				r.Port = c.ListenPort
			}
			// Peer names are comments in the node's config.
			for _, p := range c.Peers {
				named[p.PublicKey] = sanitize.Line(p.Name)
			}
		}
		for _, p := range is.Peers {
			pr := &PeerReport{Name: named[p.PublicKey], PublicKey: p.PublicKey, Endpoint: p.Endpoint, Addr: hostAddr(p.AllowedIPs)}
			pr.Handshake = handshakeAge(st.Now, p.Handshake)
			pr.RX, pr.TX = p.RX, p.TX
			// A name wglink wouldn't ask about by name isn't pinged
			// through either. status.sh skips such names, so this is a
			// second guard: without it, a ping through one would stop
			// the whole report ("invalid ping target").
			if ping && pr.Addr.IsValid() && node.Removable(name) {
				targets = append(targets, node.PingTarget{Iface: name, Addr: pr.Addr})
				if !slices.Contains(through, name) {
					through = append(through, name)
				}
			}
			r.Peers = append(r.Peers, pr)
		}
		// Named peers first, by name; then the rest by key.
		slices.SortFunc(r.Peers, func(a, b *PeerReport) int {
			if (a.Name == "") != (b.Name == "") {
				return cmp.Compare(len(b.Name), len(a.Name))
			}
			return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.PublicKey, b.PublicKey))
		})
	}
	pings := map[node.PingTarget]node.Ping{}
	untested := ""
	if len(targets) > 0 {
		// The interfaces pinged through are read again after the pings,
		// so that a handshake a ping made counts.
		ps, err := nd.Status(ctx, through, targets)
		if err != nil {
			return nil, err
		}
		pings = ps.Pings
		if ps.NoPing {
			untested = "no ping here"
		}
		for _, r := range lr.Ifaces {
			after := ps.Ifaces[r.Name]
			if after == nil || !slices.Contains(through, r.Name) {
				continue
			}
			for _, p := range r.Peers {
				for _, q := range after.Peers {
					if q.PublicKey == p.PublicKey {
						p.Handshake = handshakeAge(ps.Now, q.Handshake)
						p.RX, p.TX = q.RX, q.TX
					}
				}
			}
		}
	}
	for _, r := range lr.Ifaces {
		for _, p := range r.Peers {
			res, pinged := pings[node.PingTarget{Iface: r.Name, Addr: p.Addr}]
			if res.OK {
				p.RTT = res.RTT
			}
			why := ""
			if p.Addr.IsValid() && slices.Contains(through, r.Name) {
				why = untested
			}
			p.State, p.Note = judge(p.Handshake, pinged, res.OK, res.RTT, why)
		}
	}
	return lr, nil
}

// hostAddr picks the address to ping a peer at: its first single-address
// AllowedIP, preferring IPv4.
func hostAddr(allowed []netip.Prefix) netip.Addr {
	var v6 netip.Addr
	for _, p := range allowed {
		if !p.IsSingleIP() {
			continue
		}
		if p.Addr().Is4() {
			return p.Addr()
		}
		if !v6.IsValid() {
			v6 = p.Addr()
		}
	}
	return v6
}
