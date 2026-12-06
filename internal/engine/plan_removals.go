package engine

import (
	"fmt"
	"maps"
	"slices"
	"sort"
)

// planRemovals finds the interfaces this inventory's state file records
// that are no longer wanted, and the ones Options.Prune names among those it
// doesn't record. A config with wglink's marker is not enough: the marker
// names a network, not an inventory, and another inventory can have set up
// interfaces on the same node.
func (s *Session) planRemovals(p *Plan) {
	for _, nodeName := range slices.Sorted(maps.Keys(p.facts)) {
		if !p.inNodeScope(nodeName) {
			continue
		}
		f := p.facts[nodeName]
		kept := func(r *Removal) {
			if r.KeepsLink = f.OtherLinks[r.Iface]; r.KeepsLink {
				r.Reason += fmt.Sprintf("; only wglink's files go: the link %s there isn't a WireGuard interface and stays", r.Iface)
			}
			p.Removals = append(p.Removals, r)
		}
		for _, iface := range slices.Sorted(maps.Keys(p.recorded[nodeName])) {
			network := p.recorded[nodeName][iface]
			if !p.inNetScope(network) {
				continue
			}
			n, ok := s.Inv.Networks[network]
			reason, renamed := "network removed from wglink.yaml", false
			if ok {
				if _, member := n.Member(nodeName); member && n.IfaceName() == iface {
					continue
				}
				reason = "no longer a member of " + network
				if _, member := n.Member(nodeName); member {
					reason, renamed = "interface renamed to "+n.IfaceName(), true
				}
			}
			kept(&Removal{Node: nodeName, Network: network, Iface: iface, Reason: reason, Renamed: renamed})
		}
		for _, iface := range p.others[nodeName] {
			if slices.Contains(p.opts.Prune, iface) {
				kept(&Removal{Node: nodeName, Network: f.Managed[iface], Iface: iface, Unrecorded: true,
					Reason: fmt.Sprintf("has wglink's marker, %s, but isn't in this inventory's state file; removed because of --prune", markerOf(f.Managed[iface]))})
			}
		}
	}
	sort.SliceStable(p.Removals, func(i, j int) bool {
		a, b := p.Removals[i], p.Removals[j]
		return a.Node+a.Iface < b.Node+b.Iface
	})
	for _, name := range p.opts.Prune {
		if !slices.ContainsFunc(p.Removals, func(r *Removal) bool { return r.Unrecorded && r.Iface == name }) {
			p.warn("--prune %s: on the nodes this plan changes, there is no %s that wglink set up and this inventory's state file doesn't record, so nothing is pruned", name, name)
		}
	}
}

// planForgets finds the members the state file records for a network
// that no longer wants them, and that have nothing left of it for a
// removal to take away: the node was asked, and has no config of this
// inventory's for the network, as after a removal whose answer was lost on
// the way back; or it is a manual node, where wglink removes nothing. Only
// the state file's record of such a member goes. Without this, the record
// stayed for good, every plan asked the node about the interface again,
// and a network deleted from wglink.yaml stayed in the state file.
//
// A node that wasn't reached keeps its record: what it has is unknown. So
// does a node outside --node, as in planRemovals.
func (s *Session) planForgets(p *Plan, scoped []string) {
	for _, network := range scoped {
		sn := s.State.Networks[network]
		if sn == nil {
			continue
		}
		n := s.Inv.Networks[network]
		iface := stateIface(network, sn.Iface)
		for _, name := range sn.MemberNames() {
			if _, ok := s.Inv.Nodes[name]; !ok || !p.inNodeScope(name) {
				continue // a node gone from wglink.yaml has its own removal
			}
			reason := "network removed from wglink.yaml"
			if n != nil {
				if _, member := n.Member(name); member {
					continue // planNetwork sets it up again, under the network's name
				}
				reason = "no longer a member of " + network
			}
			if slices.ContainsFunc(p.Removals, func(r *Removal) bool { return r.Node == name && r.Network == network && !r.Unrecorded }) {
				continue // its interface is there, and planRemovals removes it
			}
			if s.manual(name) {
				p.Removals = append(p.Removals, &Removal{Node: name, Network: network, Iface: iface, Forget: true,
					Reason: fmt.Sprintf("%s; %s is a manual node: delete its config for %s there by hand", reason, name, network)})
				continue
			}
			f := p.facts[name]
			if f == nil {
				continue
			}
			p.Removals = append(p.Removals, &Removal{Node: name, Network: network, Iface: iface, Forget: true,
				Reason: fmt.Sprintf("%s; its config is no longer on %s", reason, name)})
			if i := f.Ifaces[iface]; i != nil && i.Up && !p.own[name][iface] {
				// No config says it is wglink's, so wglink can't remove it.
				p.warn("%s: %s still runs there, without a config from wglink, so wglink forgets it and leaves it alone; take it down by hand if nothing else uses it", name, iface)
			}
		}
	}
	sort.SliceStable(p.Removals, func(i, j int) bool {
		a, b := p.Removals[i], p.Removals[j]
		return a.Node+a.Iface < b.Node+b.Iface
	})
}
