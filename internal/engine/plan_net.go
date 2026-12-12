package engine

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/state"
	"github.com/gureetk/wglink/internal/wgconf"
)

// adopts reports whether apply takes member's interface iface over with
// --adopt: a config wglink didn't write, a WireGuard interface running
// without a config, or a config with wglink's marker that this inventory's
// state file doesn't record. Such an interface gets a new key (D4), also
// when a key file is there already: the file can be another's, and what
// apply replaces is replaced whole.
func (p *Plan) adopts(member, iface string) bool {
	if !p.opts.Adopt || !p.applies(member) {
		return false
	}
	i := p.facts[member].Ifaces[iface]
	switch {
	case i == nil:
		return false
	case i.Conf == node.ConfUnmanaged:
		return true
	case i.Conf == node.ConfNone:
		return i.Up && i.Link == node.LinkWireGuard
	default:
		return p.recorded[member][iface] == ""
	}
}

// lostKey reports whether member's key file for iface is gone while the
// state file records a key for the member there (D4). Apply makes a new
// one, which its peers need too.
func (p *Plan) lostKey(n *config.Network, iface, member string, sn *state.Network) bool {
	f := p.facts[member]
	if sn == nil || f == nil || !f.Have["wg"] || stateIface(n.Name, sn.Iface) != iface {
		return false
	}
	sm, i := sn.Members[member], f.Ifaces[iface]
	if sm == nil || sm.PubKey == "" || i == nil || i.PubKey != "" || i.KeyFileBad || len(i.BadKeys) > 0 {
		return false
	}
	// A member that a rename hasn't reached yet has the recorded key under
	// its old name, and the new name gets a new key.
	for other, network := range p.recorded[member] {
		if network == n.Name && other != iface {
			return false
		}
	}
	return true
}

// planNetwork compares each member's interface with what it should be.
func (s *Session) planNetwork(ctx context.Context, p *Plan, n *config.Network) *NetPlan {
	a := p.assigned[n.Name]
	np := &NetPlan{Name: n.Name, Iface: n.IfaceName(), Subnet: a.Subnet, Subnet6: a.Subnet6, Port: a.Port}
	p.keys[n.Name] = map[string]string{}
	sn := s.State.Networks[n.Name]
	np.New6 = a.Subnet6.IsValid() && !n.IPv6.Subnet.IsValid() && (sn == nil || !sn.Subnet6.IsValid())
	var hide6 netip.Prefix // addresses the plan doesn't show
	if np.New6 {
		hide6 = a.Subnet6
	}
	from := map[string]string{} // where each member's key came from
	for _, m := range n.Members {
		key := ""
		if mn := s.Inv.Nodes[m.Name].Manual; mn != nil {
			key, from[m.Name] = mn.PubKey, "in wglink.yaml"
		} else if f := p.facts[m.Name]; f != nil {
			if i := f.Ifaces[np.Iface]; i != nil {
				key, from[m.Name] = i.PubKey, "as it reports"
				if len(i.BadKeys) > 0 {
					p.keyProblem("network %s: %s sent a public key for %s that isn't a valid WireGuard key (from its %s), so wglink won't use it; check %s on %s",
						n.Name, m.Name, np.Iface, andList(i.BadKeys), np.Iface, m.Name)
				}
			}
		} else if sn != nil && sn.Members[m.Name] != nil {
			key, from[m.Name] = sn.Members[m.Name].PubKey, "as the state file records"
		}
		if p.rotating(m.Name) || p.adopts(m.Name, np.Iface) {
			key = "" // peers wait for the new one
		}
		p.keys[n.Name][m.Name] = key
	}
	p.checkSameKeys(n, from)
	if len(n.Members) < 2 {
		p.warn("network %s has fewer than two members, so there is nothing to connect yet", n.Name)
	}
	for _, m := range n.Members {
		switch {
		case p.keys[n.Name][m.Name] != "" || p.applies(m.Name):
		case s.manual(m.Name):
			p.warn("network %s: %s has no key yet, so its peers leave it out; run \"wglink export %s %s\" to make one", n.Name, m.Name, n.Name, m.Name)
		default:
			p.warn("network %s: %s has no key yet, so its peers leave it out until it is applied too", n.Name, m.Name)
		}
	}
	s.warnUnreachablePairs(ctx, p, n)
	s.checkRoutes(p, n)
	if f := p.facts[n.Hub]; f != nil && a.Subnet6.IsValid() && !f.Forward6 && !f.Forward6Iface {
		p.warn("network %s: %s can't pass IPv6 between the others until IPv6 forwarding is on there; turn it on with \"sysctl -w net.ipv6.conf.all.forwarding=1\" and keep it in /etc/sysctl.d/", n.Name, n.Hub)
	}
	s.planPSKs(p, n, sn)

	for _, m := range n.Members {
		mp := &MemberPlan{Node: m.Name, Addr: a.Addrs[m.Name]}
		np.Members = append(np.Members, mp)
		if s.manual(m.Name) {
			s.planManual(ctx, p, n, mp, sn)
			continue
		}
		f := p.facts[m.Name]
		switch {
		case f == nil:
			mp.Action, mp.Reasons = Skip, []string{"unreachable"}
			continue
		case !p.inNodeScope(m.Name):
			mp.Action, mp.Reasons = Skip, []string{"not selected"}
			if i := f.Ifaces[np.Iface]; i != nil {
				p.warnPending(m.Name, np.Iface, i.Pending, s.RevertAfter)
			}
			continue
		}
		mp.NewKey = p.keys[n.Name][m.Name] == ""
		adopted := p.adopts(m.Name, np.Iface)
		mp.Rotate = p.rotating(m.Name) || adopted
		lost := mp.NewKey && !mp.Rotate && p.lostKey(n, np.Iface, m.Name, sn)
		if i := f.Ifaces[np.Iface]; mp.NewKey && !mp.Rotate && i != nil && i.KeyFileBad {
			// key.sh keeps a key file that isn't empty, and apply would
			// stop there; only a rotation replaces it.
			p.problem("%s: its key file for %s is there, but wg can't read a key from it, as after a hand edit; wglink doesn't replace a key it can't read on its own: put it back, or run \"wglink rotate %s %s\" to make %s a new key pair",
				m.Name, np.Iface, n.Name, m.Name, m.Name)
		}
		if lost {
			p.warn("network %s: %s's key file for %s is gone, though the state file records its key; apply makes a new key pair there, and its peers take the new public key when they are applied too",
				n.Name, m.Name, np.Iface)
		}
		want := s.desired(ctx, p, n, m.Name)
		iface := f.Ifaces[np.Iface]
		mp.want, mp.was = want, iface
		if iface == nil {
			iface = &node.Iface{}
		}
		rename := fmt.Sprintf("give network %s another interface name with \"wglink net set %s --iface NAME\"", n.Name, n.Name)
		switch {
		case !iface.Up:
		case iface.Link == node.LinkOther:
			// Such as "iface: eth0". --adopt is for WireGuard interfaces.
			p.problem("%s: %s is a network link there that isn't a WireGuard interface, so wglink won't use or change it, with or without --adopt; %s",
				m.Name, np.Iface, rename)
		case iface.Link != node.LinkWireGuard && f.Have["wg"]:
			// Without wg, checkNodes says what to install.
			p.problem("%s: couldn't tell whether %s there is a WireGuard interface, because \"wg show interfaces\" failed, so wglink won't change it; check that command on %s",
				m.Name, np.Iface, m.Name)
		}
		switch iface.Conf {
		case node.ConfNone:
			mp.Action = Create
			mp.Reasons = []string{fmt.Sprintf("new interface, %d %s", len(want.Peers), Plural(len(want.Peers), "peer", "peers"))}
			if iface.Up && iface.Link == node.LinkWireGuard {
				// It runs, but not from a config in the node's directory, as
				// one set up by systemd-networkd, NetworkManager or
				// "wg-quick up" with a config elsewhere does; or wglink's
				// own, whose config was deleted.
				if !p.opts.Adopt {
					p.problem("%s: %s is running there, but there is no %s.conf from wglink, so it may not be wglink's to change; rerun with --adopt to replace it, or %s",
						m.Name, np.Iface, np.Iface, rename)
				}
				mp.Action, mp.Reasons = Restart, []string{"replace a running interface that has no config from wglink"}
			}
		case node.ConfUnmanaged:
			if !p.opts.Adopt {
				p.problem("%s: %s.conf exists and wasn't written by wglink; rerun with --adopt to replace it", m.Name, np.Iface)
			}
			mp.Action, mp.Reasons = Restart, []string{"replace a config wglink didn't write"}
		case node.ConfManaged:
			s.compare(mp, iface, want, sn, hide6)
			if p.recorded[m.Name][np.Iface] == "" {
				// wglink wrote it, but not from this inventory as far as its
				// state file knows: another inventory's network on the same
				// node, also if it has this network's name, or this one's
				// after its state file was lost, or after the node left
				// wglink.yaml with the interface still on it and came back.
				if !p.opts.Adopt {
					hint := ""
					if f.Managed[np.Iface] == n.Name {
						hint = "if it is this inventory's own, as after its state file was lost, \"wglink state rebuild\" records it again; "
					}
					p.problem("%s: %s.conf there has wglink's marker, %s, but this inventory's state file doesn't record it, so it may be another inventory's and wglink won't change it; %srerun with --adopt to take it over, or %s",
						m.Name, np.Iface, markerOf(f.Managed[np.Iface]), hint, rename)
				}
				// Taking it over writes it, so that the state file records it.
				if mp.Action == Keep {
					mp.Action = Live
				}
				mp.Reasons = append([]string{"take over a config this inventory has no record of"}, mp.Reasons...)
			}
		}
		if iface.Pending != node.NotPending {
			// An earlier apply wrote the config that is there and couldn't
			// confirm it. Even if nothing differs, it isn't "up to date":
			// the node may be about to undo it. Writing it again, with a
			// new timer and a confirmation, settles it.
			p.warnPending(m.Name, np.Iface, iface.Pending, s.RevertAfter)
			if iface.Up && iface.PendingLoad == node.NotLoaded && (mp.Action == Keep || mp.Action == Live) {
				// A live write loads peers and keys alone. That settles
				// the change only if the interface runs its config, or
				// one that differs from it in what a live load sets. The
				// node says so (node.PendingLoad) for a write that got
				// that far; for any other the interface may run the
				// config from before, with another address or MTU.
				mp.Action = Restart
				mp.Reasons = append([]string{fmt.Sprintf("%s doesn't record that config as loaded, as when an apply is cut off between putting it in place and loading it", m.Name)}, mp.Reasons...)
			}
			if mp.Action == Keep {
				mp.Action = Live
			}
			mp.Reasons = append([]string{"settle a change that wasn't confirmed"}, mp.Reasons...)
		}
		var why []string
		switch {
		case adopted:
			why = append(why, "new key, as --adopt always makes one")
		case mp.Rotate:
			why = append(why, "rotate its key")
		case lost:
			why = append(why, "new key, as its key file is gone")
		case mp.NewKey:
			why = append(why, "new key")
		case iface.ConfKeyBad == "missing":
			// Taken out by hand: the interface fails at its next start.
			why = append(why, "put back the private key its config lacks")
		case iface.ConfKeyBad != "":
			why = append(why, "replace a private key in its config that wg can't read")
		case iface.StaleKey():
			// Its key file changed, but the config or the interface still has the old key.
			why = append(why, "load its new key")
		}
		why = append(why, s.pskReasons(p, n, m.Name, iface)...)
		if len(why) > 0 {
			mp.Reasons = append(mp.Reasons, why...)
			if mp.Action == Keep {
				mp.Action = Live
			}
		}
		if off := forwardReason(want, iface); off != "" {
			// A write turns forwarding on too, after its load; with nothing
			// else to change, apply only turns it on.
			mp.Reasons = append(mp.Reasons, off)
			if mp.Action == Keep {
				mp.Action, mp.forwardOnly = Live, true
			}
		}
	}
	return np
}

// forwardReason says that a hub's interface doesn't forward, as when
// something other than wglink started it: an rc script, or "wg-quick up"
// by hand, where no drop-in of wglink's runs. want is the member's config,
// which says whether it is a hub and which address families it forwards,
// as for a write (node.ForwardFamilies); iface is what the probe found.
// Only an interface that is up as a WireGuard interface, and whose
// forwarding the probe read as off, counts: one that is down gets started,
// which turns forwarding on with it, and a value the probe couldn't read
// is nothing to do.
func forwardReason(want wgconf.Interface, iface *node.Iface) string {
	if !iface.Up || iface.Link != node.LinkWireGuard {
		return ""
	}
	if text := forwardingText(forwardingOff(want, iface.Forwarding)); text != "" {
		return text + ", turn it on"
	}
	return ""
}

// forwardingOff returns the address families that config i forwards, as a
// hub's (node.ForwardFamilies, the fact a write goes by), and that read,
// what a node reported for its interface, has as off; and how many i
// forwards. A family the node couldn't read isn't off: wglink changes
// nothing it can't read.
func forwardingOff(i wgconf.Interface, read map[string]node.Forwarding) (off []string, of int) {
	families := node.ForwardFamilies(i)
	for _, family := range families {
		if read[family] == node.ForwardOff {
			off = append(off, family)
		}
	}
	return off, len(families)
}

// forwardingText says which of the of address families a hub forwards are
// off: "forwarding is off" for all of them, or the one that is,
// "IPv6 forwarding is off"; "" for none.
func forwardingText(off []string, of int) string {
	switch {
	case len(off) == 0:
		return ""
	case len(off) < of:
		return map[string]string{"ipv4": "IPv4", "ipv6": "IPv6"}[off[0]] + " forwarding is off"
	}
	return "forwarding is off"
}

// checkSameKeys makes two members with one public key a problem. Each other
// member would get two peers with that key, and wg would keep only one of
// them; each of the two would list its own key as a peer's. It happens when
// a node reports another member's key, or the state file records one.
func (p *Plan) checkSameKeys(n *config.Network, from map[string]string) {
	owners := map[string][]string{}
	for _, m := range n.Members {
		if k := p.keys[n.Name][m.Name]; k != "" {
			owners[k] = append(owners[k], m.Name)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(owners)) {
		names := owners[k]
		if len(names) < 2 {
			continue
		}
		sort.Strings(names)
		who := make([]string, len(names))
		for i, name := range names {
			who[i] = name + " (" + from[name] + ")"
		}
		p.keyProblem("network %s: %s have the same public key, so their peers can't tell them apart; find out which of them really has it, and give the other a new key",
			n.Name, andList(who))
	}
}

// keyOwner returns the member of network other than except that has key.
func (p *Plan) keyOwner(network, key, except string) string {
	for _, name := range slices.Sorted(maps.Keys(p.keys[network])) {
		if name != except && p.keys[network][name] == key {
			return name
		}
	}
	return ""
}

// planManual checks whether a manual node's exported config is still current.
func (s *Session) planManual(ctx context.Context, p *Plan, n *config.Network, mp *MemberPlan, sn *state.Network) {
	hint := fmt.Sprintf("run \"wglink export %s %s\" and load it there", n.Name, mp.Node)
	var sm *state.Member
	if sn != nil {
		sm = sn.Members[mp.Node]
	}
	switch {
	case p.keys[n.Name][mp.Node] == "":
		mp.Action, mp.Reasons = Export, []string{"no key yet: " + hint}
	case sm == nil || sm.Applied == "":
		mp.Action, mp.Reasons = Export, []string{"not exported yet: " + hint}
	case sm.PubKey != "" && sm.PubKey != p.keys[n.Name][mp.Node]:
		// The device has one key pair for all its networks, and an export
		// for another network gave it a new one. The config this network
		// gave it still has the old private key, which its peers stop
		// taking once they are applied. The config's text doesn't show
		// it: the device's own key isn't in there.
		mp.Action, mp.Reasons = Export, []string{fmt.Sprintf("its key pair changed since this config was exported: run \"wglink export %s %s\", fill in the private key from the export that made the new pair, and load it there", n.Name, mp.Node)}
	case sm.Applied != wgconf.Hash(ExportText(s.desired(ctx, p, n, mp.Node), mp.Node)):
		mp.Action, mp.Reasons = Export, []string{"its config changed: " + hint}
	default:
		mp.Action = Keep
		if changed := s.changedPSKs(p, n, mp.Node, sm); len(changed) > 0 {
			mp.Action, mp.Reasons = Export, []string{fmt.Sprintf("preshared %s changed on %s: %s", Plural(len(changed), "key", "keys"), strings.Join(changed, ", "), hint)}
		}
	}
}

// new6Reason stands for the changes a new random IPv6 subnet makes to a
// member's config, whose addresses the plan doesn't show (NetPlan.New6).
const new6Reason = "IPv6 addresses from a subnet chosen at apply"

// compare classifies an existing managed config against the desired one.
// The reasons leave out the addresses in hide6, a subnet the plan drew
// and doesn't show, and say new6Reason instead.
func (s *Session) compare(mp *MemberPlan, iface *node.Iface, want wgconf.Interface, sn *state.Network, hide6 netip.Prefix) {
	// A config that differs from the last one recorded was edited on the
	// node, unless it is what an apply wrote and couldn't confirm: the
	// state file records a config only once it is confirmed.
	if sn != nil && iface.Pending == node.NotPending {
		if sm := sn.Members[mp.Node]; sm != nil && sm.Applied != "" && sm.Applied != wgconf.Hash(iface.Config) {
			mp.Drift = true
		}
	}
	have, err := wgconf.Parse(iface.Config)
	if err != nil {
		mp.Action, mp.Reasons = Restart, []string{"unreadable config: " + err.Error()}
		return
	}
	change, why := wgconf.Compare(have, want)
	if hide6.IsValid() {
		_, why = wgconf.Compare(have, without(want, hide6))
		why = append(why, new6Reason)
	}
	mp.Reasons = why
	switch change {
	case wgconf.Same:
		mp.Action = Keep
		switch {
		case !iface.Up:
			mp.Action, mp.Reasons = Start, []string{"interface is down"}
		case wgconf.Hash(iface.Config) != wgconf.Hash(wgconf.Render(want)):
			// Same settings, different text: put the file back as wglink writes it.
			mp.Action, mp.Reasons = Live, []string{"undo edits made on the node"}
		case notLoaded(iface, sn, mp.Node):
			// What wglink would write is there, but the state file doesn't
			// record it, as when an apply stopped between putting the file
			// in place and loading it. What runs is unknown: load it all.
			mp.Drift = false
			mp.Action, mp.Reasons = Restart, []string{"load the config that is there: the state file doesn't record it as loaded, as after an apply that stopped before loading it"}
		}
	case wgconf.Live:
		mp.Action = Live
	case wgconf.Restart:
		mp.Action = Restart
	}
	if mp.Drift {
		mp.Reasons = append([]string{"edited on the node since the last apply"}, mp.Reasons...)
	}
}

// without returns i with no address in subnet: none of its own, and none
// in its peers' allowed IPs.
func without(i wgconf.Interface, subnet netip.Prefix) wgconf.Interface {
	in := func(p netip.Prefix) bool { return p.Bits() >= subnet.Bits() && subnet.Contains(p.Addr()) }
	i.Addresses = slices.DeleteFunc(slices.Clone(i.Addresses), in)
	i.Peers = slices.Clone(i.Peers)
	for k := range i.Peers {
		i.Peers[k].AllowedIPs = slices.DeleteFunc(slices.Clone(i.Peers[k].AllowedIPs), in)
	}
	return i
}

// notLoaded reports whether a member's config, which the plan found to be
// the one wglink would write, may not be the one its interface runs: the
// state file records another config as the member's last one, or none.
//
// apply records a config only once it is loaded (and, with a timer,
// confirmed). A write that stops after the new config is in place and
// before it is loaded, because the load failed or the connection dropped,
// leaves the new file beside an interface that runs the old one, and the
// state file with the old config. On a node with a timer that write is
// pending, and the plan settles it (see planNetwork), with a restart unless
// the node noted the config as loaded; on one without, the files alone
// looked up to date. A config the state file doesn't record
// at all for a recorded member is one that apply wrote and never heard
// back about. A state file that doesn't record the member says nothing
// about what runs; planNetwork deals with such a config.
func notLoaded(iface *node.Iface, sn *state.Network, member string) bool {
	if sn == nil || iface.Pending != node.NotPending {
		return false
	}
	sm := sn.Members[member]
	return sm != nil && sm.Applied != wgconf.Hash(iface.Config)
}

// desired renders what member's interface should look like. Peers without
// a key yet get a placeholder; apply puts their keys in once they exist
// (MemberPlan.config).
func (s *Session) desired(ctx context.Context, p *Plan, n *config.Network, member string) wgconf.Interface {
	a := p.assigned[n.Name]
	i := wgconf.Interface{
		Network:    n.Name,
		Addresses:  []netip.Prefix{netip.PrefixFrom(a.Addrs[member], a.Subnet.Bits())},
		ListenPort: a.Port,
		MTU:        n.MTU,
	}
	if e := s.Inv.Nodes[member].Endpoint; s.manual(member) && e != nil && e.None {
		i.ListenPort = 0 // nobody dials it, so any port will do
	}
	keepalive := n.Keepalive
	if k := s.Inv.Nodes[member].Keepalive; k != 0 {
		keepalive = k
	}
	if ip, ok := a.Addrs6[member]; ok {
		i.Addresses = append(i.Addresses, netip.PrefixFrom(ip, a.Subnet6.Bits()))
	}
	i.Forward = n.Hub != "" && member == n.Hub
	for _, peer := range n.Members {
		if !n.Linked(member, peer.Name) {
			continue
		}
		key := p.keys[n.Name][peer.Name]
		if key == "" {
			if !p.applies(peer.Name) {
				continue // no key yet and none coming in this run
			}
			key = "(new key for " + peer.Name + ")"
		}
		endpoint := ""
		if e, err := s.Endpoint(ctx, peer.Name); err == nil && !e.None {
			endpoint = e.Dial(a.Port)
		}
		allowed := []netip.Prefix{netip.PrefixFrom(a.Addrs[peer.Name], 32)}
		if ip, ok := a.Addrs6[peer.Name]; ok {
			allowed = append(allowed, netip.PrefixFrom(ip, 128))
		}
		allowed = append(allowed, peer.Routes...)
		if peer.Name == n.Hub {
			// The rest of the network, and every subnet routed in it, is behind the hub.
			allowed = []netip.Prefix{a.Subnet}
			if a.Subnet6.IsValid() {
				allowed = append(allowed, a.Subnet6)
			}
			for _, m := range n.Members {
				if m.Name != member {
					allowed = append(allowed, m.Routes...)
				}
			}
		}
		i.Peers = append(i.Peers, wgconf.Peer{
			Name:         peer.Name,
			PublicKey:    key,
			PresharedKey: s.pskOn(p, n, member, peer.Name),
			AllowedIPs:   allowed,
			Endpoint:     endpoint,
			Keepalive:    keepalive,
		})
	}
	return i
}
