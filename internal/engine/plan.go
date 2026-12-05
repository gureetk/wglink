package engine

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/ipam"
	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/state"
	"github.com/gureetk/wglink/internal/wgconf"
)

// Action is what apply will do to one interface.
type Action int

const (
	Keep    Action = iota // already right
	Create                // new interface
	Live                  // peers change; loaded with wg syncconf
	Restart               // interface settings change
	Start                 // config is right but the interface is down
	Skip                  // unreachable, or left out with --node
	Export                // a manual node needs its config exported again
)

// Options narrow a plan.
type Options struct {
	Networks []string // only these networks; all when empty
	Nodes    []string // only change these nodes; all when empty
	Adopt    bool     // replace configs wglink didn't write, and running interfaces it didn't set up
	NoRevert bool     // don't arm the timer that undoes a change cutting off an SSH node
	Rotate   []string // replace these nodes' keys
	// Prune names interfaces to remove as well, on the nodes where a
	// config of that name has wglink's marker but this inventory's state
	// file doesn't record it. Such an interface can be another inventory's.
	Prune []string
}

// Plan is the difference between wglink.yaml and the nodes.
type Plan struct {
	Networks []*NetPlan
	Removals []*Removal
	Problems []string // apply refuses while any exist
	Warnings []string

	opts  Options
	facts map[string]*node.Facts
	// recorded holds, for each probed node, the configs with wglink's
	// marker there that this inventory's state file records, by interface
	// name, with the network each is recorded for. See Session.recordedOn.
	recorded map[string]map[string]string
	// own holds, for each probed node, the interface names that are this
	// inventory's there, or that this plan removes or replaces, so that
	// their addresses, routes and ports don't count as someone else's. A
	// recorded config that stays after this plan, as one --net leaves out,
	// isn't in it (Session.frees).
	own map[string]map[string]bool
	// others holds, for each probed node, the configs with wglink's marker
	// that are neither recorded nor under a name wglink.yaml gives the node.
	others   map[string][]string
	assigned map[string]*ipam.Assigned
	keys     map[string]map[string]string // network -> node -> public key
	// keyProblems are the Problems about members' public keys, which
	// export refuses on too.
	keyProblems []string
	psks        map[string]map[pair]pskState // network -> preshared keys
}

// NetPlan is one network's plan.
type NetPlan struct {
	Name    string
	Iface   string
	Subnet  netip.Prefix
	Subnet6 netip.Prefix // zero without IPv6
	// New6: Subnet6 is a random one drawn for this plan, since neither
	// wglink.yaml nor the state file has one for the network yet. The
	// members' configs are rendered with it, and an apply of this plan
	// records it; a plan that isn't applied throws it away, and the next
	// one draws another. So the plan shows it as not chosen yet.
	New6    bool
	Port    uint16
	Members []*MemberPlan
}

// MemberPlan is one node's interface in a network.
type MemberPlan struct {
	Node    string
	Addr    netip.Addr
	Action  Action
	Reasons []string
	NewKey  bool // apply creates the node's key first
	Rotate  bool // the new key replaces one it has
	Drift   bool // the node's config changed since the last apply
}

// Removal is an interface wglink wrote that should no longer exist.
type Removal struct {
	Node    string
	Network string
	Iface   string
	Reason  string
	Gone    bool // the node left wglink.yaml; only state can be cleaned up
	// Forget: the node no longer has the interface, as after a removal
	// whose answer was lost, or it is a manual node, where wglink can
	// remove nothing. Only the state file's record of the member goes.
	Forget bool
	// Renamed: the node stays a member of the network under the network's
	// new interface name, so it keeps its recorded address.
	Renamed bool
	// KeepsLink: the link of that name on the node isn't a WireGuard
	// interface, so only wglink's files for it are removed.
	KeepsLink bool
	// Unrecorded: this inventory's state file doesn't record the interface,
	// and Options.Prune names it. Network is the one its marker names, which
	// can be another inventory's, so removing it changes nothing in state.
	Unrecorded bool
}

// Changes counts planned actions on nodes.
func (p *Plan) Changes() (create, live, restart, remove int) {
	for _, n := range p.Networks {
		for _, m := range n.Members {
			switch m.Action {
			case Create:
				create++
			case Live:
				live++
			case Restart, Start:
				restart++
			}
		}
	}
	for _, r := range p.Removals {
		if !r.stateOnly() {
			remove++
		}
	}
	return
}

// stateOnly reports whether a removal changes nothing on the node, only
// the state file.
func (r *Removal) stateOnly() bool { return r.Gone || r.Forget }

// Forgets counts the members whose record apply drops from the state file
// without changing anything on a node (Removal.Gone and Removal.Forget).
func (p *Plan) Forgets() int {
	n := 0
	for _, r := range p.Removals {
		if r.stateOnly() {
			n++
		}
	}
	return n
}

// Exports counts manual nodes whose config needs exporting. Empty doesn't
// count them, as apply doesn't export; plan's summary and --exit-code do.
func (p *Plan) Exports() int {
	n := 0
	for _, np := range p.Networks {
		for _, m := range np.Members {
			if m.Action == Export {
				n++
			}
		}
	}
	return n
}

// Empty reports whether applying would change nothing on any node and
// nothing in the state file.
func (p *Plan) Empty() bool {
	c, l, r, d := p.Changes()
	return c+l+r+d+p.Forgets() == 0
}

func (p *Plan) problem(format string, args ...any) {
	p.Problems = append(p.Problems, fmt.Sprintf(format, args...))
}

// keyProblem is a problem with a member's public key.
func (p *Plan) keyProblem(format string, args ...any) {
	p.problem(format, args...)
	p.keyProblems = append(p.keyProblems, p.Problems[len(p.Problems)-1])
}

func (p *Plan) warn(format string, args ...any) {
	p.Warnings = append(p.Warnings, fmt.Sprintf(format, args...))
}

// Plan probes the nodes involved and works out what apply would change.
func (s *Session) Plan(ctx context.Context, opts Options) (*Plan, error) {
	p := &Plan{opts: opts, facts: map[string]*node.Facts{}, keys: map[string]map[string]string{}, psks: map[string]map[pair]pskState{}}
	scoped, err := s.scope(opts.Networks)
	if err != nil {
		return nil, err
	}
	for _, name := range opts.Nodes {
		if _, ok := s.Inv.Nodes[name]; !ok {
			return nil, fmt.Errorf("no node named %s", name)
		}
	}
	for _, name := range opts.Rotate {
		if s.manual(name) {
			return nil, fmt.Errorf("%s is a manual node; give it a new key with wglink export --new-key", name)
		}
		member := false
		for _, n := range scoped {
			if net, ok := s.Inv.Networks[n]; ok {
				_, in := net.Member(name)
				member = member || in
			}
		}
		if !member {
			return nil, fmt.Errorf("%s isn't in %s", name, strings.Join(scoped, ", "))
		}
	}

	for _, name := range opts.Prune {
		if !node.Removable(name) {
			return nil, fmt.Errorf("--prune: %q can't be the name of an interface wglink set up", name)
		}
	}

	// Addresses Load dropped from the state file: the allocator gives
	// those members new ones below.
	for _, msg := range s.State.Dropped {
		p.warn("%s", msg)
	}

	// Ask each node about the interfaces it has, or should have.
	ifaces := map[string]map[string]bool{}
	want := func(nodeName, iface string) {
		if ifaces[nodeName] == nil {
			ifaces[nodeName] = map[string]bool{}
		}
		ifaces[nodeName][iface] = true
	}
	for _, name := range scoped {
		if n, ok := s.Inv.Networks[name]; ok {
			for _, m := range n.Members {
				if !s.manual(m.Name) {
					want(m.Name, n.IfaceName())
				}
			}
		}
		if sn, ok := s.State.Networks[name]; ok {
			for _, m := range sn.MemberNames() {
				if _, ok := s.Inv.Nodes[m]; !ok {
					p.Removals = append(p.Removals, &Removal{Node: m, Network: name, Iface: stateIface(name, sn.Iface), Reason: "node removed from wglink.yaml", Gone: true})
					p.warn("%s is no longer in wglink.yaml; remove %s on it by hand", m, stateIface(name, sn.Iface))
					continue
				}
				if !s.manual(m) {
					want(m, stateIface(name, sn.Iface))
				}
			}
		}
	}
	var mu sync.Mutex
	probeErrs := s.each(ctx, keys(ifaces), func(ctx context.Context, name string) error {
		nd, err := s.Node(name)
		if err != nil {
			return err
		}
		f, err := nd.Probe(ctx, keys(ifaces[name]))
		if err != nil {
			return err
		}
		mu.Lock()
		p.facts[name] = f
		mu.Unlock()
		return nil
	})
	for _, name := range keys(probeErrs) {
		if p.inNodeScope(name) {
			p.problem("%v", probeErrs[name])
		} else {
			p.warn("%v", probeErrs[name])
		}
	}

	s.askOldNames(ctx, p)
	s.sortConfigs(p)
	s.checkWGPorts(p)

	// Endpoints for members of networks being planned.
	members := map[string]bool{}
	for _, name := range scoped {
		if n, ok := s.Inv.Networks[name]; ok {
			for _, m := range n.Members {
				members[m.Name] = true
			}
		}
	}
	endpointErrs := s.each(ctx, keys(members), func(ctx context.Context, name string) error {
		_, err := s.Endpoint(ctx, name)
		return err
	})
	for _, name := range keys(endpointErrs) {
		p.problem("%s: endpoint: %v", name, endpointErrs[name])
	}

	// Each network is resolved on its own: one that can't be, as when its
	// subnet now overlaps an address on a member, is a problem for that
	// network, and only a warning when --net leaves it out. The others are
	// planned all the same, and keep clear of what it pins or has recorded.
	assigned, failed, err := ipam.ResolveEach(s.ipamRequest(p))
	if err != nil {
		p.problem("%v", err)
		return p, nil
	}
	p.assigned = assigned
	for _, name := range keys(failed) {
		for _, line := range strings.Split(failed[name].Error(), "\n") {
			if p.inNetScope(name) {
				p.problem("%s", line)
			} else {
				p.warn("%s", line)
			}
		}
	}

	for _, name := range scoped {
		if n, ok := s.Inv.Networks[name]; ok && assigned[name] != nil {
			p.Networks = append(p.Networks, s.planNetwork(ctx, p, n))
		}
	}
	s.planRemovals(p)
	s.planForgets(p, scoped)
	s.checkNodes(p, members)
	s.checkRevert(p)
	return p, nil
}

// checkRevert warns about SSH nodes that will change but can't undo a
// change that cuts wglink off from them, and about the one change that a
// node's timer can't undo.
func (s *Session) checkRevert(p *Plan) {
	if p.opts.NoRevert {
		return
	}
	warned := map[string]bool{}
	for _, np := range p.Networks {
		for _, mp := range np.Members {
			switch mp.Action {
			case Keep, Skip, Export:
				continue
			}
			if _, confirm := s.confirmer(mp.Node); !confirm {
				continue
			}
			if s.canRevert(p, mp.Node) {
				// Said with and without --adopt: it is what --adopt means
				// here, and the plan is where its user decides.
				if replacesRunning(p.facts[mp.Node].Ifaces[np.Iface]) {
					p.warn("%s: --adopt replaces the %s that is running there, and that can't be undone: if the change cuts wglink off from %s, its timer takes wglink's %s down again, and the one that ran before doesn't come back, since wglink has no config to start it from",
						mp.Node, np.Iface, mp.Node, np.Iface)
				}
				continue
			}
			if warned[mp.Node] {
				continue
			}
			warned[mp.Node] = true
			p.warn("%s has no systemd, so if a change cuts wglink off from it, it can't undo the change by itself", mp.Node)
		}
	}
}

// canRevert reports whether a node can arm the timer that undoes a change.
func (s *Session) canRevert(p *Plan, name string) bool {
	f := p.facts[name]
	return f != nil && f.Systemd && f.Have["systemd-run"]
}

// scope lists the networks to plan: the named ones, or every network in
// wglink.yaml and every one recorded in state.
func (s *Session) scope(names []string) ([]string, error) {
	if len(names) > 0 {
		for _, n := range names {
			_, inInv := s.Inv.Networks[n]
			_, inState := s.State.Networks[n]
			if !inInv && !inState {
				return nil, fmt.Errorf("no network named %s", n)
			}
		}
		out := slices.Clone(names)
		sort.Strings(out)
		return slices.Compact(out), nil
	}
	all := map[string]bool{}
	for n := range s.Inv.Networks {
		all[n] = true
	}
	for n := range s.State.Networks {
		all[n] = true
	}
	return keys(all), nil
}

// manual reports whether a node is one wglink can't reach, such as a phone.
func (s *Session) manual(name string) bool {
	n, ok := s.Inv.Nodes[name]
	return ok && n.Manual != nil
}

func (p *Plan) rotating(name string) bool { return slices.Contains(p.opts.Rotate, name) }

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

// applies reports whether apply runs on the node this time: it was reached
// and is selected.
func (p *Plan) applies(name string) bool { return p.facts[name] != nil && p.inNodeScope(name) }

func (p *Plan) inNodeScope(name string) bool {
	return len(p.opts.Nodes) == 0 || slices.Contains(p.opts.Nodes, name)
}

func (p *Plan) inNetScope(name string) bool {
	return len(p.opts.Networks) == 0 || slices.Contains(p.opts.Networks, name)
}

func stateIface(network, iface string) string {
	if iface != "" {
		return iface
	}
	return "wg-" + network
}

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
	for _, iface := range keys(f.Managed) {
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
	for _, network := range keys(s.State.Networks) {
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
		for _, iface := range keys(f.Managed) {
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
	errs := s.each(ctx, keys(ask), func(ctx context.Context, name string) error {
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
	for _, name := range keys(errs) {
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
	for _, nodeName := range keys(p.facts) {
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
		for _, iface := range keys(f.Managed) {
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

// checkWGPorts reports the nodes where wg couldn't list its interfaces'
// ports, as under Ubuntu 26.04's AppArmor profile where /run/wireguard
// exists. Which UDP ports there are wglink's own is then unknown, and used
// leaves the node's ports out of the plan. Taking them all for someone
// else's, as wglink did, made a port wglink's own interface holds "already
// in use", which sent the reader after a clash that wasn't there.
func (s *Session) checkWGPorts(p *Plan) {
	for _, name := range keys(p.facts) {
		// Without wg, checkNodes says what to install.
		if f := p.facts[name]; f.WGPortsKnown || !f.Have["wg"] {
			continue
		}
		const msg = "%s: couldn't tell which UDP ports there belong to WireGuard interfaces, because \"wg show all listen-port\" failed, so wglink can't tell which ports are free there; check that command on %s"
		if p.inNodeScope(name) {
			p.problem(msg, name, name)
		} else {
			p.warn(msg, name, name)
		}
	}
}

// ipamRequest gathers every network, what was recorded and what each probed node already uses.
func (s *Session) ipamRequest(p *Plan) ipam.Request {
	req := ipam.Request{
		Pool:     s.Inv.Defaults.Pool,
		Prefix:   s.Inv.Defaults.Prefix,
		BasePort: uint16(s.Inv.Defaults.Port),
		Used:     map[string][]ipam.Use{},
		Ports:    map[string][]uint16{},
	}
	for _, name := range s.Inv.NetworkNames() {
		n := s.Inv.Networks[name]
		net := ipam.Net{Name: name, Subnet: n.Subnet.Prefix, IPv6: n.IPv6.On, Subnet6: n.IPv6.Subnet, Port: uint16(n.Port)}
		for _, m := range n.Members {
			net.Members = append(net.Members, ipam.Member{Node: m.Name, Addr: m.Addr})
			// Subnets routed through a member are taken on every member.
			for _, r := range m.Routes {
				for _, other := range n.Members {
					req.Used[other.Name] = append(req.Used[other.Name], ipam.Use{Prefix: r, What: fmt.Sprintf("subnet routed through %s in %s", m.Name, name)})
				}
			}
		}
		if sn, ok := s.State.Networks[name]; ok {
			net.Prev = ipam.Assigned{Subnet: sn.Subnet, Subnet6: sn.Subnet6, Port: sn.Port, Addrs: sn.Addrs()}
		}
		req.Networks = append(req.Networks, net)
	}
	for name, f := range p.facts {
		uses, ports := used(f, p.own[name])
		req.Used[name], req.Ports[name] = append(req.Used[name], uses...), ports
	}
	return req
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

// used lists a node's addresses, routes and UDP ports, leaving out the
// interfaces named in own (see Plan.own). A config with wglink's marker
// doesn't make an interface this inventory's: what another inventory set up
// on the node is in use like anything else there.
//
// It lists no ports for a node where wg couldn't say which ports are its
// interfaces' (Facts.WGPortsKnown): one of them can be an own interface's,
// and "unknown" must not read as "in use". checkWGPorts reports such a node.
func used(f *node.Facts, own map[string]bool) ([]ipam.Use, []uint16) {
	skip := func(iface string) bool { return own[iface] }
	var out []ipam.Use
	for _, a := range f.Addrs {
		if !skip(a.Iface) && !ignorable(a.Prefix) {
			out = append(out, ipam.Use{Prefix: a.Prefix.Masked(), What: "address on " + a.Iface})
		}
	}
	for _, r := range f.Routes {
		if skip(r.Dev) || ignorable(r.Prefix) {
			continue
		}
		what := "route"
		if r.Dev != "" {
			what += " via " + r.Dev
		}
		if r.Table != "" && r.Table != "main" {
			what += " in table " + r.Table
		}
		out = append(out, ipam.Use{Prefix: r.Prefix, What: what})
	}
	if !f.WGPortsKnown {
		return out, nil
	}
	// Where wg reports port 0, as wireguard-go does on a host without
	// IPv6, the probe has put the port of the interface's config in its
	// place (wg_ports in probe.sh), for every interface on the node.
	ownPorts := map[uint16]bool{}
	for iface, port := range f.WGPorts {
		if skip(iface) {
			ownPorts[port] = true
		}
	}
	var ports []uint16
	for _, port := range f.UDPPorts {
		if !ownPorts[port] {
			ports = append(ports, port)
		}
	}
	return out, ports
}

func ignorable(p netip.Prefix) bool {
	a := p.Addr()
	return p.Bits() == 0 || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsLinkLocalMulticast()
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
			mp.Reasons = []string{fmt.Sprintf("new interface, %d %s", len(want.Peers), plural(len(want.Peers), "peer", "peers"))}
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
	}
	return np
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
	for _, k := range keys(owners) {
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
	for _, name := range keys(p.keys[network]) {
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
			mp.Action, mp.Reasons = Export, []string{fmt.Sprintf("preshared %s changed on %s: %s", plural(len(changed), "key", "keys"), strings.Join(changed, ", "), hint)}
		}
	}
}

// warnPending says what becomes of a change to iface on nodeName that an
// earlier apply made and couldn't confirm. after is how long a node waits
// for the confirmation.
func (p *Plan) warnPending(nodeName, iface string, pending node.Pending, after time.Duration) {
	switch pending {
	case node.PendingArmed:
		p.warn("%s: an earlier apply changed %s there and couldn't confirm it; %s undoes that change when its timer runs out, %s after that apply at the latest, unless an apply settles it first",
			nodeName, iface, nodeName, after)
	case node.PendingStale:
		p.warn("%s: an earlier apply changed %s there and couldn't confirm it, and the timer that would have undone the change is gone, as after %s restarted; the change stays, unconfirmed, until an apply settles it",
			nodeName, iface, nodeName)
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
// pending, and the plan settles it (see planNetwork); on one without, the
// files alone looked up to date. A config the state file doesn't record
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
// a key yet get a placeholder; apply renders again once keys exist.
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

// checkRoutes finds members that are already on a subnet another member
// routes, where wg-quick couldn't add the route, and routing members that
// won't forward.
func (s *Session) checkRoutes(p *Plan, n *config.Network) {
	for _, m := range n.Members {
		if len(m.Routes) == 0 {
			continue
		}
		var v4, v6 []netip.Prefix
		for _, r := range m.Routes {
			if r.Addr().Is4() {
				v4 = append(v4, r)
			} else {
				v6 = append(v6, r)
			}
		}
		f := p.facts[m.Name]
		if f != nil && len(v4) > 0 && !f.Forward4 {
			p.warn("%s routes %s for the others, but IP forwarding is off there; turn it on with \"sysctl -w net.ipv4.ip_forward=1\" and keep it in /etc/sysctl.d/", m.Name, joinPrefixes(v4))
		}
		if f != nil && len(v6) > 0 && !f.Forward6 {
			p.warn("%s routes %s for the others, but IPv6 forwarding is off there; turn it on with \"sysctl -w net.ipv6.conf.all.forwarding=1\" and keep it in /etc/sysctl.d/", m.Name, joinPrefixes(v6))
		}
		for _, other := range n.Members {
			f := p.facts[other.Name]
			if other.Name == m.Name || f == nil {
				continue
			}
			uses, _ := used(f, p.own[other.Name])
			for _, r := range m.Routes {
				for _, u := range uses {
					if u.Prefix.Overlaps(r) {
						p.problem("network %s: %s is on %s itself (%s), so it can't also reach it through %s; leave %s out or drop the route", n.Name, other.Name, r, u.What, m.Name, other.Name)
						break
					}
				}
			}
		}
	}
}

func joinPrefixes(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ", ")
}

func (s *Session) warnUnreachablePairs(ctx context.Context, p *Plan, n *config.Network) {
	dialable := func(name string) bool {
		e, err := s.Endpoint(ctx, name)
		return err == nil && !e.None
	}
	for i, a := range n.Members {
		for _, b := range n.Members[i+1:] {
			if n.Linked(a.Name, b.Name) && !dialable(a.Name) && !dialable(b.Name) {
				p.warn("network %s: neither %s nor %s has an endpoint, so they can't reach each other", n.Name, a.Name, b.Name)
			}
		}
	}
}

// planRemovals finds the interfaces this inventory's state file records
// that are no longer wanted, and the ones Options.Prune names among those it
// doesn't record. A config with wglink's marker is not enough: the marker
// names a network, not an inventory, and another inventory can have set up
// interfaces on the same node.
func (s *Session) planRemovals(p *Plan) {
	for _, nodeName := range keys(p.facts) {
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
		for _, iface := range keys(p.recorded[nodeName]) {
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

// markerOf says which network a config's marker names, for messages.
func markerOf(network string) string {
	if network == "" {
		return "for a network it doesn't name"
	}
	return "for a network named " + network
}

// checkNodes reports missing tools, missing privileges and other trouble.
func (s *Session) checkNodes(p *Plan, members map[string]bool) {
	for _, name := range keys(members) {
		f := p.facts[name]
		if f == nil || !p.inNodeScope(name) {
			continue
		}
		n := s.Inv.Nodes[name]
		if !f.Have["wg"] || !f.Have["wg-quick"] {
			p.problem("%s: wireguard-tools is not installed (%s)", name, InstallHint(f.OS, "wireguard-tools"))
		}
		if !f.Have["ip"] {
			p.problem("%s: iproute2 is not installed (%s)", name, InstallHint(f.OS, "iproute2"))
		}
		switch {
		case f.UID < 0:
			p.problem("%s: couldn't tell which user wglink runs as there (\"id -u\" printed no number); wglink needs root there", name)
		case f.UID != 0:
			p.problem("%s: wglink needs root there; connect as root or set sudo: true", name)
		}
		if !f.Systemd && n.Service != "none" {
			p.warn("%s has no systemd, so its tunnels won't come back after a reboot", name)
		}
		if n.Reach() == config.ReachPCT && !f.Module {
			p.warn("%s can't see the wireguard kernel module; if its tunnel fails to start, run \"modprobe wireguard\" on %s and add wireguard to /etc/modules-load.d/", name, n.PCT.Via)
		}
	}
}

// InstallHint is the command that installs pkg on the given OS ID.
func InstallHint(osID, pkg string) string {
	switch osID {
	case "debian", "ubuntu", "raspbian", "linuxmint", "pop":
		return "apt install " + pkg
	case "fedora", "rhel", "centos", "rocky", "almalinux":
		return "dnf install " + pkg
	case "alpine":
		return "apk add " + pkg
	case "arch", "manjaro":
		return "pacman -S " + pkg
	case "opensuse-leap", "opensuse-tumbleweed", "sles":
		return "zypper install " + pkg
	}
	return "install " + pkg
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
