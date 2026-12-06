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
