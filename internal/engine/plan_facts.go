package engine

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/gureetk/wglink/internal/node"
)

// recordedOn sorts out which of the configs with wglink's marker on a node
// this inventory's state file records. It returns them by interface name,
// with the network each is recorded for.
//
// The marker names a network, not an inventory, and another inventory (a
// wglink.yaml in another directory) can have set up interfaces on the same
// node, also for a network of the same name. So the marker alone makes
// nothing this inventory's. A config counts as recorded only if the state
// file has the node as a member of a network, and either
//
//   - its marker names that network, and the key file beside it holds the
//     public key the state file records for the member; or
//   - the config has the interface name the state file records for that
//     network, its marker names that network or none that can be read, and
//     the member's recorded key wasn't found under another name.
//
// The first is how the interface of a member that a rename hasn't reached
// yet is found. The state file records one interface name per network, and
// has the new one from the first new interface on (see Apply), while a
// member that apply left out with --node, as it must while the member is
// unreachable, still has the old one. Its key was made on that node for
// that interface, and the state file has the public key from there, so
// nothing another inventory made has it. Plan asks the node about such
// names in a second probe (askOldNames), since the first asks only about
// names it knows. A member has one interface per network, so while its old
// one is there, a config under the new name is someone else's.
//
// The second takes no key, so that an interface stays this inventory's
// when its key file was replaced or lost, or the state file has no key
// for the member.
func (s *Session) recordedOn(nodeName string, f *node.Facts) map[string]string {
	out := map[string]string{}
	keyed := map[string]bool{} // networks whose member's recorded key was found
	for _, iface := range slices.Sorted(maps.Keys(f.Managed)) {
		network := f.Managed[iface]
		sn := s.State.Networks[network]
		if sn == nil {
			continue
		}
		sm, i := sn.Members[nodeName], f.Ifaces[iface]
		if sm != nil && sm.PubKey != "" && i != nil && i.PubKey == sm.PubKey {
			out[iface], keyed[network] = network, true
		}
	}
	for _, network := range slices.Sorted(maps.Keys(s.State.Networks)) {
		sn := s.State.Networks[network]
		iface := stateIface(network, sn.Iface)
		marker, managed := f.Managed[iface]
		if !managed || sn.Members[nodeName] == nil || out[iface] != "" || keyed[network] {
			continue
		}
		if marker == network || marker == "" {
			out[iface] = network
		}
	}
	return out
}

// askOldNames probes nodes again about configs that may be this inventory's
// under a name the state file no longer has for their network: see
// recordedOn. That takes the public key of the config's key file, which a
// probe reports only for the interfaces it is asked about. Most plans find
// no such config and probe once.
func (s *Session) askOldNames(ctx context.Context, p *Plan) {
	ask := map[string][]string{}
	for nodeName, f := range p.facts {
		for _, iface := range slices.Sorted(maps.Keys(f.Managed)) {
			network := f.Managed[iface]
			sn := s.State.Networks[network]
			if sn == nil || f.Ifaces[iface] != nil || !node.Removable(iface) {
				continue
			}
			if sm := sn.Members[nodeName]; sm != nil && sm.PubKey != "" && stateIface(network, sn.Iface) != iface {
				ask[nodeName] = append(ask[nodeName], iface)
			}
		}
	}
	var mu sync.Mutex
	errs := s.each(ctx, slices.Sorted(maps.Keys(ask)), func(ctx context.Context, name string) error {
		nd, err := s.Node(name)
		if err != nil {
			return err
		}
		f, err := nd.Probe(ctx, ask[name])
		if err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		for _, iface := range ask[name] {
			if i := f.Ifaces[iface]; i != nil {
				p.facts[name].Ifaces[iface] = i
			}
		}
		return nil
	})
	// The node answered the first probe a moment ago. Without the second,
	// its old interface isn't found, and is listed as one this inventory
	// doesn't record.
	for _, name := range slices.Sorted(maps.Keys(errs)) {
		if p.inNodeScope(name) {
			p.problem("%v", errs[name])
		} else {
			p.warn("%v", errs[name])
		}
	}
}

// sortConfigs sorts each probed node's configs with wglink's marker into the
// ones this inventory's state file records (p.recorded) and the rest, and
// works out which interface names are this inventory's on the node (p.own).
// Of the rest, a config under a name wglink.yaml gives the node is planNetwork's
// to deal with; any other is left alone and listed in a warning, unless
// Options.Prune names it (p.others, for planRemovals).
func (s *Session) sortConfigs(p *Plan) {
	p.recorded, p.own, p.others = map[string]map[string]string{}, map[string]map[string]bool{}, map[string][]string{}
	wanted := s.ownIfaces()
	for _, nodeName := range slices.Sorted(maps.Keys(p.facts)) {
		f := p.facts[nodeName]
		p.recorded[nodeName] = s.recordedOn(nodeName, f)
		own := map[string]bool{}
		for iface := range wanted[nodeName] {
			own[iface] = true
		}
		for iface, network := range p.recorded[nodeName] {
			if s.frees(p, nodeName, network) {
				own[iface] = true
			}
		}
		p.own[nodeName] = own
		for _, iface := range slices.Sorted(maps.Keys(f.Managed)) {
			if p.recorded[nodeName][iface] != "" || wanted[nodeName][iface] {
				continue
			}
			p.others[nodeName] = append(p.others[nodeName], iface)
			if p.inNodeScope(nodeName) && slices.Contains(p.opts.Prune, iface) {
				// planRemovals removes it first, so what it holds is free.
				own[iface] = true
				continue
			}
			// The name is the node's text. Only one that Remove takes goes
			// into a command to copy: such a name has nothing a shell reads.
			way := fmt.Sprintf("\"wglink apply --node %s --prune %s\" removes it", nodeName, iface)
			if !node.Removable(iface) {
				way = "delete it there by hand: wglink removes no interface of that name"
			}
			p.warn("%s: %s there has wglink's marker, %s, but this inventory's state file doesn't record it, so wglink leaves it alone; it may be another inventory's. If it is a leftover of this one, %s",
				nodeName, iface, markerOf(f.Managed[iface]), way)
		}
	}
}

// frees reports whether a config this inventory's state file records on a
// node for network, under a name wglink.yaml doesn't give the node there,
// holds nothing another network may not have: the network still has the
// node, and only renamed its interface, so what it holds is the network's
// own; or this plan removes it (see planRemovals). Otherwise, as for a
// network deleted from wglink.yaml when --net or --node leaves its removal
// out of this run, its interface keeps running, and its port and addresses
// are in use like anything else on the node.
func (s *Session) frees(p *Plan, nodeName, network string) bool {
	if n, ok := s.Inv.Networks[network]; ok {
		if _, member := n.Member(nodeName); member {
			return true
		}
	}
	return p.inNodeScope(nodeName) && p.inNetScope(network)
}

// ownIfaces lists, for each node, the interface names wglink.yaml gives
// it: one for each network it is a member of. What has such a name on the
// node is wglink's, or apply replaces it (--adopt), or the plan has a
// problem with it. The same name on a node outside the network is just
// another link there.
func (s *Session) ownIfaces() map[string]map[string]bool {
	ours := map[string]map[string]bool{}
	for _, n := range s.Inv.Networks {
		for _, m := range n.Members {
			if ours[m.Name] == nil {
				ours[m.Name] = map[string]bool{}
			}
			ours[m.Name][n.IfaceName()] = true
		}
	}
	return ours
}

// markerOf says which network a config's marker names, for messages.
func markerOf(network string) string {
	if network == "" {
		return "for a network it doesn't name"
	}
	return "for a network named " + network
}
