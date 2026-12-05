package engine

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/state"
	"github.com/gureetk/wglink/internal/wgconf"
)

// Rebuilt is what Rebuild recovered for one network.
type Rebuilt struct {
	Name    string
	Iface   string
	Subnet  netip.Prefix // zero if no member had the network's config
	Subnet6 netip.Prefix // zero without IPv6
	Port    uint16
	Members []RebuiltMember
	Notes   []string // disagreements between members' configs
	// Problems are public keys rebuild couldn't trust, and so left out.
	Problems []string
}

// RebuiltMember is one member's recovered address, and where it came from.
type RebuiltMember struct {
	Node string
	Addr netip.Addr // zero if not found
	From string     // "its config", "its peers' configs, ...", or why it wasn't found
	// KeyFromPeers: its public key came from its peers' configs, which all
	// agree on it, as wglink couldn't read the member's own.
	KeyFromPeers bool
}

// Rebuild puts the state file back together from the configs on the nodes,
// for when it was lost or went out of date. A member wglink can't read
// directly, such as a manual or unreachable one, is taken from its peers'
// configs. Its public key is taken from them only if every peer that names
// it gives the same valid key, and no other member has it; a manual node's
// key comes from wglink.yaml. Manual nodes are assumed to have their
// current config.
//
// It reads the nodes first, then takes the inventory's lock and checks
// that wglink.yaml and the state file are still the ones it started from
// (a *ChangedError if not, with nothing saved).
func (s *Session) Rebuild(ctx context.Context, networks []string) ([]*Rebuilt, error) {
	names := networks
	if len(names) == 0 {
		names = s.Inv.NetworkNames()
	}
	ifaces := map[string][]string{}
	for _, name := range names {
		n, ok := s.Inv.Networks[name]
		if !ok {
			return nil, fmt.Errorf("no network named %s", name)
		}
		for _, m := range n.Members {
			if !s.manual(m.Name) {
				ifaces[m.Name] = append(ifaces[m.Name], n.IfaceName())
			}
		}
	}
	var mu sync.Mutex
	facts := map[string]*node.Facts{}
	errs := s.each(ctx, keys(ifaces), func(ctx context.Context, name string) error {
		nd, err := s.Node(name)
		if err != nil {
			return err
		}
		f, err := nd.Probe(ctx, ifaces[name])
		if err != nil {
			return err
		}
		mu.Lock()
		facts[name] = f
		mu.Unlock()
		return nil
	})

	var out []*Rebuilt
	var manual [][2]string
	// From here to the end under the lock, recording manual nodes
	// included: until then the state file lacks what their exports
	// recorded, and another command would plan from that.
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	for _, name := range names {
		n := s.Inv.Networks[name]
		r, sn := s.rebuildNetwork(n, facts, errs)
		out = append(out, r)
		if sn == nil {
			delete(s.State.Networks, name)
			continue
		}
		s.State.Networks[name] = sn
		for _, m := range n.Members {
			if s.manual(m.Name) && sn.Members[m.Name] != nil && s.Inv.Nodes[m.Name].Manual.PubKey != "" {
				manual = append(manual, [2]string{name, m.Name})
			}
		}
	}
	// SaveState never saves a file Load would refuse.
	if err := s.SaveState(); err != nil {
		return nil, err
	}
	// Record each manual node's config as given, with the preshared keys its
	// peers have, so plan doesn't ask for exports.
	for _, nm := range manual {
		e, _, err := s.planExport(ctx, nm[0], nm[1], false)
		if err == nil {
			err = s.recordExport(ctx, e)
		}
		if err != nil {
			return out, fmt.Errorf("%s: %w", nm[1], err)
		}
	}
	return out, nil
}

// rebuildNetwork reads one network's state out of its members' configs.
func (s *Session) rebuildNetwork(n *config.Network, facts map[string]*node.Facts, errs map[string]error) (*Rebuilt, *state.Network) {
	iface := n.IfaceName()
	r := &Rebuilt{Name: n.Name, Iface: iface}
	sn := &state.Network{Iface: iface, Members: map[string]*state.Member{}}
	configs := map[string]wgconf.Interface{}
	unusable := map[string]bool{} // members whose config rebuild couldn't use
	for _, m := range n.Members {
		f := facts[m.Name]
		if f == nil || f.Managed[iface] != n.Name || f.Ifaces[iface] == nil {
			continue
		}
		c, err := wgconf.Parse(f.Ifaces[iface].Config)
		if err != nil {
			continue
		}
		// wglink writes the IPv4 address first, but a hand edit or a
		// hostile node can put them in any order: take each by family.
		addr, addr6 := byFamily(c.Addresses)
		if !addr.IsValid() {
			r.Problems = append(r.Problems, fmt.Sprintf("%s's %s config has no IPv4 Address, so rebuild didn't use it", m.Name, iface))
			unusable[m.Name] = true
			continue
		}
		subnet, port := addr.Masked(), c.ListenPort
		if err := state.CheckSubnet(subnet); err != nil {
			r.Problems = append(r.Problems, fmt.Sprintf("%s's %s config has Address %s, which wglink can't use (subnet %v), so rebuild didn't use the config", m.Name, iface, addr, err))
			unusable[m.Name] = true
			continue
		}
		configs[m.Name] = c
		if addr6.IsValid() {
			switch err := state.CheckSubnet6(addr6.Masked()); {
			case err != nil:
				r.Problems = append(r.Problems, fmt.Sprintf("%s's %s config has Address %s, which wglink can't use (IPv6 subnet %v), so rebuild recorded no IPv6 subnet from it", m.Name, iface, addr6, err))
			case !sn.Subnet6.IsValid():
				sn.Subnet6 = addr6.Masked()
			}
		}
		switch {
		case !sn.Subnet.IsValid():
			sn.Subnet, sn.Port = subnet, port
		case subnet != sn.Subnet || port != sn.Port:
			r.Notes = append(r.Notes, fmt.Sprintf("%s has %s udp/%d, unlike the others; plan will change it", m.Name, subnet, port))
		}
		// An address that can't be a member's in the network's subnet
		// isn't recorded, and plan gives the member another.
		ip := addr.Addr()
		if err := state.CheckAddr(sn.Subnet, ip); err != nil {
			if subnet == sn.Subnet {
				r.Notes = append(r.Notes, fmt.Sprintf("%s's address %v; plan will give it another", m.Name, err))
			}
			ip = netip.Addr{}
		}
		i := f.Ifaces[iface]
		if len(i.BadKeys) > 0 {
			r.Problems = append(r.Problems, fmt.Sprintf("%s sent a public key for %s that isn't a valid WireGuard key (from its %s), so none was recorded for it; check %s on %s", m.Name, iface, andList(i.BadKeys), iface, m.Name))
		}
		sn.Members[m.Name] = &state.Member{IP: ip, PubKey: i.PubKey, Applied: wgconf.Hash(i.Config)}
	}
	if len(configs) == 0 {
		return r, nil
	}
	r.Subnet, r.Subnet6, r.Port = sn.Subnet, sn.Subnet6, sn.Port

	// Members without a config of their own are taken from their peers'.
	views := map[string]*peerView{}
	for _, m := range n.Members {
		if sn.Members[m.Name] == nil {
			views[m.Name] = peersView(m.Name, configs, sn.Subnet)
		}
	}
	// A key two members have can't be both's. One that peers give for a
	// member is dropped; two members' own are left for plan to refuse.
	owners := map[string][]string{}
	for _, m := range n.Members {
		key := ""
		switch pv := views[m.Name]; {
		case sn.Members[m.Name] != nil:
			key = sn.Members[m.Name].PubKey
		case s.manual(m.Name):
			key = s.Inv.Nodes[m.Name].Manual.PubKey
		case pv != nil:
			key = pv.agreed
		}
		if key != "" {
			owners[key] = append(owners[key], m.Name)
		}
	}
	for _, k := range keys(owners) {
		names := owners[k]
		if len(names) < 2 {
			continue
		}
		var dropped []string
		for _, name := range names {
			if pv := views[name]; pv != nil && pv.agreed != "" && !s.manual(name) {
				pv.agreed, pv.shared = "", true
				dropped = append(dropped, name)
			}
		}
		msg := fmt.Sprintf("%s have the same public key", andList(names))
		if len(dropped) > 0 {
			msg += fmt.Sprintf(", so rebuild recorded none for %s, as it came from %s peers' configs", andList(dropped), plural(len(dropped), "its", "their"))
		} else {
			msg += "; plan will refuse until one of them gets a new key"
		}
		r.Problems = append(r.Problems, msg)
	}

	for _, m := range n.Members {
		rm := RebuiltMember{Node: m.Name}
		why := "it has no " + iface
		switch {
		case s.manual(m.Name):
			why = "manual node"
		case errs[m.Name] != nil:
			why = "unreachable"
		case unusable[m.Name]:
			why = "its config isn't usable"
		}
		pv := views[m.Name]
		switch {
		case sn.Members[m.Name] != nil:
			rm.Addr, rm.From = sn.Members[m.Name].IP, "its config"
		case pv == nil:
			rm.From = "not found (" + why + ")"
		default:
			sm := &state.Member{IP: pv.addr}
			sn.Members[m.Name] = sm
			rm.Addr = pv.addr
			switch {
			case s.manual(m.Name) && s.Inv.Nodes[m.Name].Manual.PubKey != "":
				sm.PubKey = s.Inv.Nodes[m.Name].Manual.PubKey
				rm.From = "its peers' configs, key from wglink.yaml (" + why + ")"
			case s.manual(m.Name):
				rm.From = "its peers' configs, no key (" + why + ")"
			case pv.agreed != "":
				sm.PubKey, rm.KeyFromPeers = pv.agreed, true
				rm.From = "its peers' configs, key too (" + why + ")"
			default:
				rm.From = "its peers' configs, no key (" + why + ")"
				if !pv.shared {
					r.Problems = append(r.Problems, fmt.Sprintf("%s: %s, so rebuild recorded no key for it; until %s is applied again, plan leaves it out of its peers' configs",
						m.Name, pv.disagreement(), m.Name))
				}
			}
		}
		r.Members = append(r.Members, rm)
	}
	return r, sn
}

// byFamily returns the first IPv4 and the first IPv6 address of a config's
// Address line. An IPv4-mapped address counts as IPv6, for CheckSubnet6 to
// refuse.
func byFamily(addrs []netip.Prefix) (v4, v6 netip.Prefix) {
	for _, a := range addrs {
		switch {
		case a.Addr().Is4() && !v4.IsValid():
			v4 = a
		case a.Addr().Is6() && !v6.IsValid():
			v6 = a
		}
	}
	return v4, v6
}

// peerView is what a member's peers' configs say about it.
type peerView struct {
	addr   netip.Addr
	agreed string              // the key every peer that names it gives, if valid
	keys   map[string][]string // the peers that name it, by the key each gives
	shared bool                // the agreed key is another member's too
}

// peersView finds a member in its peers' configs by the name wglink writes
// above each peer. Its address is the first one found, in peer name order.
// Its key counts only if every peer that names it gives the same valid key.
func peersView(name string, configs map[string]wgconf.Interface, subnet netip.Prefix) *peerView {
	pv := &peerView{keys: map[string][]string{}}
	for _, owner := range keys(configs) {
		for _, p := range configs[owner].Peers {
			if p.Name != name {
				continue
			}
			key := p.PublicKey
			if !wgconf.ValidKey(key) {
				key = ""
			}
			if !slices.Contains(pv.keys[key], owner) {
				pv.keys[key] = append(pv.keys[key], owner)
			}
			for _, a := range p.AllowedIPs {
				if !pv.addr.IsValid() && a.IsSingleIP() && state.CheckAddr(subnet, a.Addr()) == nil {
					pv.addr = a.Addr()
				}
			}
		}
	}
	if !pv.addr.IsValid() {
		return nil
	}
	if len(pv.keys) == 1 {
		for k := range pv.keys {
			pv.agreed = k
		}
	}
	return pv
}

// disagreement says what is wrong with the keys a member's peers give it.
func (pv *peerView) disagreement() string {
	if len(pv.keys) == 1 {
		owners := pv.keys[""]
		whose := make([]string, len(owners))
		for i, o := range owners {
			whose[i] = o + "'s"
		}
		return fmt.Sprintf("%s %s it no valid key", andList(whose), plural(len(owners), "config gives", "configs give"))
	}
	var parts []string
	groups := keys(pv.keys)
	sort.Slice(groups, func(i, j int) bool { return pv.keys[groups[i]][0] < pv.keys[groups[j]][0] })
	for _, k := range groups {
		owners := pv.keys[k]
		what := "no valid key"
		if k != "" {
			what = shortKey(k)
		}
		parts = append(parts, fmt.Sprintf("%s %s %s", andList(owners), plural(len(owners), "gives", "give"), what))
	}
	return "its peers' configs disagree about its key: " + strings.Join(parts, ", ")
}
