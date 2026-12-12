package engine

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/gureetk/wglink/internal/ipam"
	"github.com/gureetk/wglink/internal/node"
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

	// For a member apply writes, what the plan found and worked out, so
	// that apply writes what was planned: was is its interface as the
	// plan found it, nil if there is none; want is the config it gets,
	// with a placeholder for each peer key apply makes first (see config).
	was  *node.Iface
	want wgconf.Interface

	// forwardOnly: a hub whose config is as planned, and whose interface
	// is up without forwarding, as after a start that wglink didn't make.
	// Apply turns forwarding on there and writes nothing (Session.forward).
	forwardOnly bool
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
	probeErrs := s.each(ctx, slices.Sorted(maps.Keys(ifaces)), func(ctx context.Context, name string) error {
		nd, err := s.Node(name)
		if err != nil {
			return err
		}
		f, err := nd.Probe(ctx, slices.Sorted(maps.Keys(ifaces[name])))
		if err != nil {
			return err
		}
		mu.Lock()
		p.facts[name] = f
		mu.Unlock()
		return nil
	})
	for _, name := range slices.Sorted(maps.Keys(probeErrs)) {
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
	endpointErrs := s.each(ctx, slices.Sorted(maps.Keys(members)), func(ctx context.Context, name string) error {
		_, err := s.Endpoint(ctx, name)
		return err
	})
	for _, name := range slices.Sorted(maps.Keys(endpointErrs)) {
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
	for _, name := range slices.Sorted(maps.Keys(failed)) {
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
	s.checkSSHPath(ctx, p)
	return p, nil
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
	return slices.Sorted(maps.Keys(all)), nil
}

// manual reports whether a node is one wglink can't reach, such as a phone.
func (s *Session) manual(name string) bool {
	n, ok := s.Inv.Nodes[name]
	return ok && n.Manual != nil
}

func (p *Plan) rotating(name string) bool { return slices.Contains(p.opts.Rotate, name) }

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
