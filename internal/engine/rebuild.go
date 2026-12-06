package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/state"
	"github.com/gureetk/wglink/internal/wgconf"
)

// RebuildPlan is what "state rebuild" read from the nodes, and the state
// it would save: PlanRebuild makes it, SaveRebuild saves it. In between a
// caller can show it and, if a node couldn't be reached or the state file
// couldn't be read, ask before anything is saved.
type RebuildPlan struct {
	Networks []*Rebuilt
	// Unreachable are the nodes rebuild couldn't read, in name order. A
	// member on one keeps what the state file records for it; one the
	// state file doesn't record is taken from its peers' configs.
	Unreachable []Unreached
	// Unreadable is why the state file couldn't be read, or nil. Rebuild
	// then starts from an empty state, and SaveRebuild keeps the file
	// under another name, as it keeps every state file it replaces.
	Unreadable error

	// nets holds, by name, the record to save for each network rebuild
	// worked out. A network that isn't in it keeps what the state file has.
	nets map[string]*state.Network
	// manual lists the manual members rebuild recorded anew, as network
	// and member: SaveRebuild records their configs as given.
	manual [][2]string
}

// Unreached is a node rebuild couldn't read, and why.
type Unreached struct {
	Node string
	Err  error
}

// NeedsAnswer reports whether rebuild had less to go by than it should
// have: a node couldn't be reached, or the state file couldn't be read. A
// caller asks before it saves such a plan.
func (rp *RebuildPlan) NeedsAnswer() bool { return len(rp.Unreachable) > 0 || rp.Unreadable != nil }

// Rebuilt is what rebuild found for one network, and what it records.
type Rebuilt struct {
	Name    string
	Iface   string
	Subnet  netip.Prefix // zero if there is nothing to record for the network
	Subnet6 netip.Prefix // zero without IPv6
	Port    uint16
	// Read is the number of members whose own config rebuild read.
	Read int
	// Kept says the network's record stays as the state file has it, if
	// it has one: rebuild read no member's config, or couldn't tell the
	// network's subnet or port from the configs it read.
	Kept bool
	// Unreachable are the members whose nodes couldn't be reached.
	Unreachable []string
	Members     []RebuiltMember
	Notes       []string // disagreements between members' configs, and with the state file
	// Problems are what rebuild couldn't trust, and so left out.
	Problems []string
}

// RebuiltMember is one member's recovered address, and where it came from.
type RebuiltMember struct {
	Node string
	Addr netip.Addr // zero if not found
	// From is "its config", "the state file (...)", "its peers' configs,
	// ..." or "NAME's config alone, ...", or why it wasn't found.
	From string
	// KeyFromPeers: its public key came from its peers' configs, which all
	// agree on it, as wglink couldn't read the member's own.
	KeyFromPeers bool
}

// PlanRebuild works out the state file from the configs on the nodes, for
// when it was lost or went out of date. It saves nothing: see SaveRebuild.
//
// Rebuild goes member by member, and takes for each the best it has:
//
//   - The member's own config, where wglink can read it: its address, its
//     public key and the hash of the config.
//   - Else what the state file records for the member, unchanged. That a
//     node can't be reached, or has no config just now, says nothing
//     against the record, and the record is this inventory's own, which
//     nothing a node says about another node outweighs.
//   - Else, for a member the state file doesn't know, what its peers'
//     configs say about it. Its address and its public key each count
//     only if every peer that gives one gives the same, and the key only
//     if it is valid and no other member has it. A manual node's key
//     comes from wglink.yaml.
//
// The network's subnet and port come from the members' configs. If those
// disagree, the state file's value decides if one of them has it, then the
// value wglink.yaml pins, then the value most configs have. One config
// alone doesn't replace the state file's value, unless it is the config of
// every member there is. If none of these settles it, or no member's
// config could be read, the network's record stays exactly as the state
// file has it.
//
// Members that are in the state file's record of a network and no longer
// in wglink.yaml keep their record: apply removes them by it.
func (s *Session) PlanRebuild(ctx context.Context, networks []string) (*RebuildPlan, error) {
	names := networks
	if len(names) == 0 {
		names = s.Inv.NetworkNames()
	} else if s.stateErr != nil {
		return nil, fmt.Errorf("%w; a rebuild of some networks keeps what the file records for the others, which it can't read here, so run \"wglink state rebuild\" without --net", s.stateErr)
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
	errs := s.each(ctx, slices.Sorted(maps.Keys(ifaces)), func(ctx context.Context, name string) error {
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

	rp := &RebuildPlan{Unreadable: s.stateErr, nets: map[string]*state.Network{}}
	for _, name := range slices.Sorted(maps.Keys(errs)) {
		rp.Unreachable = append(rp.Unreachable, Unreached{Node: name, Err: errs[name]})
	}
	for _, name := range names {
		n := s.Inv.Networks[name]
		r, sn, manual := s.rebuildNetwork(n, facts, errs)
		rp.Networks = append(rp.Networks, r)
		if sn == nil {
			continue
		}
		rp.nets[name] = sn
		for _, m := range manual {
			rp.manual = append(rp.manual, [2]string{name, m})
		}
	}
	return rp, nil
}

// SaveRebuild saves what PlanRebuild worked out. It takes the inventory's
// lock and checks that wglink.yaml and the state file are still the ones
// the plan started from (a *ChangedError if not, with nothing saved).
// Under the lock, just before it writes, it keeps the state file that is
// there, readable or not, as a copy with the time in its name, and returns
// that name; "" if there was no file, or the new one says the same.
func (s *Session) SaveRebuild(ctx context.Context, rp *RebuildPlan) (backup string, err error) {
	// To the end under the lock, recording manual nodes included: until
	// then the state file lacks what their exports recorded, and another
	// command would plan from that.
	unlock, err := s.lock()
	if err != nil {
		return "", err
	}
	defer unlock()
	for name, sn := range rp.nets {
		s.State.Networks[name] = sn
	}
	// Encode never gives a file Load would refuse.
	next, err := s.State.Encode()
	if err != nil {
		return "", err
	}
	path := filepath.Join(s.Dir, state.FileName)
	old, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return "", err
	case string(old) != string(next) || len(rp.manual) > 0:
		perm := fs.FileMode(0o644)
		if fi, err := os.Stat(path); err == nil {
			perm = fi.Mode().Perm()
		}
		if backup, err = state.Backup(s.Dir, old, perm, s.now()); err != nil {
			return "", fmt.Errorf("couldn't keep a copy of %s, so rebuild saved nothing: %w", state.FileName, err)
		}
	}
	if err := s.SaveState(); err != nil {
		return backup, err
	}
	// Record each new manual node's config as given, with the preshared
	// keys its peers have, so plan doesn't ask for exports.
	for _, nm := range rp.manual {
		e, _, err := s.planExport(ctx, nm[0], nm[1], false)
		if err == nil {
			err = s.recordExport(ctx, e)
		}
		if err != nil {
			return backup, fmt.Errorf("%s: %w", nm[1], err)
		}
	}
	return backup, nil
}

// ownConfig is a member's own config, as rebuild read it from its node.
type ownConfig struct {
	c           wgconf.Interface
	addr, addr6 netip.Prefix // its first IPv4 address, and IPv6 if any
	iface       *node.Iface
}

// rebuildNetwork works out one network's record. It returns nil for the
// record if the network keeps what the state file has for it, and the
// manual members it recorded anew.
func (s *Session) rebuildNetwork(n *config.Network, facts map[string]*node.Facts, errs map[string]error) (*Rebuilt, *state.Network, []string) {
	iface := n.IfaceName()
	r := &Rebuilt{Name: n.Name, Iface: iface}
	old := s.State.Networks[n.Name]
	if old == nil {
		old = &state.Network{}
	}

	// The members' own configs.
	own := map[string]*ownConfig{}
	configs := map[string]wgconf.Interface{}
	unusable := map[string]bool{} // members whose config rebuild couldn't use
	for _, m := range n.Members {
		if errs[m.Name] != nil {
			r.Unreachable = append(r.Unreachable, m.Name)
		}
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
		if err := state.CheckSubnet(addr.Masked()); err != nil {
			r.Problems = append(r.Problems, fmt.Sprintf("%s's %s config has Address %s, which wglink can't use (subnet %v), so rebuild didn't use the config", m.Name, iface, addr, err))
			unusable[m.Name] = true
			continue
		}
		if addr6.IsValid() {
			if err := state.CheckSubnet6(addr6.Masked()); err != nil {
				r.Problems = append(r.Problems, fmt.Sprintf("%s's %s config has Address %s, which wglink can't use (IPv6 subnet %v), so rebuild recorded no IPv6 subnet from it", m.Name, iface, addr6, err))
				addr6 = netip.Prefix{}
			}
		}
		own[m.Name] = &ownConfig{c: c, addr: addr, addr6: addr6, iface: f.Ifaces[iface]}
		configs[m.Name] = c
	}
	r.Read = len(own)
	// why says why a member's own config wasn't read.
	why := func(name string) string {
		switch {
		case s.manual(name):
			return "manual node"
		case errs[name] != nil:
			return "unreachable"
		case unusable[name]:
			return "its config isn't usable"
		}
		return "it has no " + iface
	}
	// keep leaves the network's record as the state file has it.
	keep := func() (*Rebuilt, *state.Network, []string) {
		r.Kept = true
		r.Subnet, r.Subnet6, r.Port = old.Subnet, old.Subnet6, old.Port
		for _, m := range n.Members {
			rm := RebuiltMember{Node: m.Name, From: "not found (" + why(m.Name) + ")"}
			if rec := old.Members[m.Name]; rec != nil {
				rm.Addr, rm.From = rec.IP, "the state file ("+why(m.Name)+")"
			}
			r.Members = append(r.Members, rm)
		}
		// But for an interface name wglink passes to no tool, which an
		// older version could record. Plan can neither look for that
		// interface nor remove it, and stops for as long as the state
		// file names it: the way on is to remove it by hand and rebuild.
		if was := stateIface(n.Name, old.Iface); s.State.Networks[n.Name] != nil && was != iface && !node.Removable(was) {
			renamed := *old
			renamed.Iface = iface
			r.Notes = append(r.Notes, fmt.Sprintf("the state file has the interface name %s for the network, which wglink passes to no tool, so it can't look for that interface or remove it; rebuild recorded %s, the name wglink.yaml gives. A member that still has %s keeps it until you take it down and delete its files there by hand",
				was, iface, was))
			return r, &renamed, nil
		}
		return r, nil, nil
	}
	if len(own) == 0 {
		return keep()
	}

	// The network's subnet and port. One config that was edited, or that
	// is another network's, must not decide them for the others.
	subnets, subnets6, ports := map[netip.Prefix][]string{}, map[netip.Prefix][]string{}, map[uint16][]string{}
	for _, m := range n.Members {
		o := own[m.Name]
		if o == nil {
			continue
		}
		subnets[o.addr.Masked()] = append(subnets[o.addr.Masked()], m.Name)
		ports[o.c.ListenPort] = append(ports[o.c.ListenPort], m.Name)
		if o.addr6.IsValid() {
			subnets6[o.addr6.Masked()] = append(subnets6[o.addr6.Masked()], m.Name)
		}
	}
	pin := "pin the right one in wglink.yaml (\"wglink net set " + n.Name + " %s\") and run \"wglink state rebuild\" again"
	// all: every member's own config was read, so the configs are the
	// whole network's word, and one of them can stand for it.
	all := len(own) == len(n.Members)
	// outweighed notes a value the state file records that rebuild kept,
	// though no config it read has it: one config alone doesn't outweigh
	// the record.
	outweighed := func(what string, recorded any, members string, flag string) {
		r.Notes = append(r.Notes, fmt.Sprintf("the state file has the %s %v; of the configs rebuild read, %s, and one config alone doesn't outweigh the state file, so rebuild kept %v. If the state file is the one that is out of date, %s",
			what, recorded, members, recorded, fmt.Sprintf(pin, flag)))
	}
	subnet, ok := settle(subnets, old.Subnet, n.Subnet.Prefix, all)
	if !ok {
		r.Problems = append(r.Problems, fmt.Sprintf("the members' configs disagree about the subnet (%s), and neither the state file nor wglink.yaml says which is the network's, so rebuild left the network's record as it was; %s",
			votes(subnets), fmt.Sprintf(pin, "--subnet SUBNET")))
		return keep()
	}
	if len(subnets[subnet]) == 0 {
		outweighed("subnet", subnet, votes(subnets), "--subnet SUBNET")
	}
	port, ok := settle(ports, old.Port, uint16(n.Port), all)
	if !ok {
		r.Problems = append(r.Problems, fmt.Sprintf("the members' configs disagree about the port (%s), and neither the state file nor wglink.yaml says which is the network's, so rebuild left the network's record as it was; %s",
			votes(ports), fmt.Sprintf(pin, "--port PORT")))
		return keep()
	}
	if len(ports[port]) == 0 {
		outweighed("port", port, votes(ports), "--port PORT")
	}
	var subnet6 netip.Prefix
	if len(subnets6) > 0 {
		switch subnet6, ok = settle(subnets6, old.Subnet6, n.IPv6.Subnet, all); {
		case !ok:
			subnet6 = old.Subnet6
			what := "none"
			if subnet6.IsValid() {
				what = "the state file's " + subnet6.String()
			}
			r.Notes = append(r.Notes, fmt.Sprintf("the members' configs disagree about the IPv6 subnet (%s); rebuild recorded %s, and plan will change the members that differ", votes(subnets6), what))
		case len(subnets6[subnet6]) == 0:
			outweighed("IPv6 subnet", subnet6, votes(subnets6), "--ipv6=SUBNET")
		}
	}
	sn := &state.Network{Iface: iface, Subnet: subnet, Subnet6: subnet6, Port: port, Members: map[string]*state.Member{}}
	r.Subnet, r.Subnet6, r.Port = subnet, subnet6, port
	// Former members: apply removes their interfaces by this record.
	for name, rec := range old.Members {
		if _, in := n.Member(name); !in {
			sn.Members[name] = rec
		}
	}

	// What the configs that were read say about each other member.
	views := map[string]*peerView{}
	for _, m := range n.Members {
		views[m.Name] = peersView(m.Name, configs, subnet)
	}
	// inSubnet returns the first of addrs that a member of the network
	// can have.
	inSubnet := func(addrs ...netip.Addr) netip.Addr {
		for _, a := range addrs {
			if a.IsValid() && state.CheckAddr(subnet, a) == nil {
				return a
			}
		}
		return netip.Addr{}
	}
	agreedAddr := func(name string) netip.Addr {
		if pv := views[name]; pv != nil {
			return pv.addr
		}
		return netip.Addr{}
	}

	// Members whose own config was read.
	for _, m := range n.Members {
		o := own[m.Name]
		if o == nil {
			continue
		}
		if o.addr.Masked() != subnet || o.c.ListenPort != port {
			r.Notes = append(r.Notes, fmt.Sprintf("%s has %s udp/%d, unlike the network's %s udp/%d; plan will change it. If that config is another inventory's network of the same name, give this one another interface name first (\"wglink net set %s --iface NAME\")",
				m.Name, o.addr.Masked(), o.c.ListenPort, subnet, port, n.Name))
		}
		// An address that can't be a member's in the network's subnet
		// isn't recorded. The member keeps the one the state file has for
		// it, or the one its peers agree on; failing those, plan gives it
		// another.
		ip := o.addr.Addr()
		if err := state.CheckAddr(subnet, ip); err != nil {
			var recorded netip.Addr
			if rec := old.Members[m.Name]; rec != nil {
				recorded = rec.IP
			}
			ip = inSubnet(recorded, agreedAddr(m.Name))
			switch {
			case ip.IsValid():
				r.Notes = append(r.Notes, fmt.Sprintf("%s's address %v; rebuild recorded %s for it, from %s", m.Name, err, ip,
					map[bool]string{true: "the state file", false: "its peers' configs"}[ip == recorded]))
			case o.addr.Masked() == subnet:
				r.Notes = append(r.Notes, fmt.Sprintf("%s's address %v; plan will give it another", m.Name, err))
			}
		}
		if len(o.iface.BadKeys) > 0 {
			r.Problems = append(r.Problems, fmt.Sprintf("%s sent a public key for %s that isn't a valid WireGuard key (from its %s), so none was recorded for it; check %s on %s", m.Name, iface, andList(o.iface.BadKeys), iface, m.Name))
		}
		sn.Members[m.Name] = &state.Member{IP: ip, PubKey: o.iface.PubKey, Applied: wgconf.Hash(o.iface.Config)}
	}

	// Members whose own config wasn't read, and that the state file
	// records: the record stays.
	kept := map[string]bool{}
	for _, m := range n.Members {
		rec := old.Members[m.Name]
		if own[m.Name] != nil || rec == nil {
			continue
		}
		kept[m.Name] = true
		copied := *rec
		sn.Members[m.Name] = &copied
		pv := views[m.Name]
		if rec.IP.IsValid() && state.CheckAddr(subnet, rec.IP) != nil {
			copied.IP = inSubnet(agreedAddr(m.Name))
			to := "plan will give it another"
			if copied.IP.IsValid() {
				to = fmt.Sprintf("rebuild recorded %s for it, from its peers' configs", copied.IP)
			}
			r.Notes = append(r.Notes, fmt.Sprintf("%s: the state file has %s for it, which isn't an address in %s; %s", m.Name, rec.IP, subnet, to))
		} else if pv != nil && !s.manual(m.Name) && rec.IP.IsValid() && pv.addr.IsValid() && pv.addr != rec.IP {
			r.Notes = append(r.Notes, fmt.Sprintf("%s: the state file has %s for it, its peers' configs have %s; rebuild kept the state file's. %s", m.Name, rec.IP, pv.addr, staleHint))
		}
		if pv != nil && !s.manual(m.Name) && rec.PubKey != "" && pv.agreed != "" && pv.agreed != rec.PubKey {
			r.Notes = append(r.Notes, fmt.Sprintf("%s: the state file has the key %s for it, its peers' configs have %s; rebuild kept the state file's. %s", m.Name, shortKey(rec.PubKey), shortKey(pv.agreed), staleHint))
		}
	}

	// A key two members have can't be both's. One that peers give for a
	// member is dropped; two members' own are left for plan to refuse.
	fromPeers := func(name string) bool { return sn.Members[name] == nil && !s.manual(name) }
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
	for _, k := range slices.Sorted(maps.Keys(owners)) {
		names := owners[k]
		if len(names) < 2 {
			continue
		}
		var dropped []string
		for _, name := range names {
			if pv := views[name]; pv != nil && pv.agreed != "" && fromPeers(name) {
				pv.agreed, pv.shared = "", true
				dropped = append(dropped, name)
			}
		}
		msg := fmt.Sprintf("%s have the same public key", andList(names))
		if len(dropped) > 0 {
			msg += fmt.Sprintf(", so rebuild recorded none for %s, as it came from %s peers' configs", andList(dropped), Plural(len(dropped), "its", "their"))
		} else {
			msg += "; plan will refuse until one of them gets a new key"
		}
		r.Problems = append(r.Problems, msg)
	}

	var manual []string
	for _, m := range n.Members {
		rm := RebuiltMember{Node: m.Name}
		pv := views[m.Name]
		switch {
		case own[m.Name] != nil:
			rm.Addr, rm.From = sn.Members[m.Name].IP, "its config"
			// The state file records the network and not this member: say
			// so, for the config can be another inventory's (the marker
			// names a network, not an inventory).
			if s.State.Networks[n.Name] != nil && old.Members[m.Name] == nil {
				rm.From += ", new to the state file"
			}
		case kept[m.Name]:
			rm.Addr, rm.From = sn.Members[m.Name].IP, "the state file ("+why(m.Name)+")"
		case pv == nil:
			rm.From = "not found (" + why(m.Name) + ")"
		case !pv.addr.IsValid():
			rm.From = "not found (" + why(m.Name) + ")"
			r.Problems = append(r.Problems, fmt.Sprintf("%s: its peers' configs disagree about its address (%s), so rebuild recorded nothing for it; plan will give it an address, which may not be the one it has",
				m.Name, votesWith(pv.addrs, "gives", "give")))
		default:
			sm := &state.Member{IP: pv.addr}
			sn.Members[m.Name] = sm
			rm.Addr = pv.addr
			// Agreement of one is no agreement: say whose word it is.
			whose := "its peers' configs"
			if len(pv.named) == 1 {
				whose = pv.named[0] + "'s config alone"
			}
			switch {
			case s.manual(m.Name) && s.Inv.Nodes[m.Name].Manual.PubKey != "":
				sm.PubKey = s.Inv.Nodes[m.Name].Manual.PubKey
				rm.From = whose + ", key from wglink.yaml (" + why(m.Name) + ")"
				manual = append(manual, m.Name)
			case s.manual(m.Name):
				rm.From = whose + ", no key (" + why(m.Name) + ")"
			case pv.agreed != "":
				sm.PubKey, rm.KeyFromPeers = pv.agreed, true
				rm.From = whose + ", key too (" + why(m.Name) + ")"
			default:
				rm.From = whose + ", no key (" + why(m.Name) + ")"
				if !pv.shared {
					r.Problems = append(r.Problems, fmt.Sprintf("%s: %s, so rebuild recorded no key for it; until %s is applied again, plan leaves it out of its peers' configs",
						m.Name, pv.disagreement(), m.Name))
				}
			}
		}
		r.Members = append(r.Members, rm)
	}
	return r, sn, manual
}

// staleHint is what to do when the state file and the nodes disagree about
// a member rebuild couldn't read, and the nodes are right.
const staleHint = "If the state file is the one that is out of date, move it aside and run \"wglink state rebuild\" again"

// settle picks a network's value (its subnet or its port) from the ones
// its members' configs have, given as the members by value. The value the
// state file records decides, if some config has it; then the value
// wglink.yaml pins, if some config has it; then the value more configs have
// than any other. A value the state file records gives way to one no
// config has only if at least two configs have that, or all is true (every
// member's config was read): one config alone doesn't outweigh the record,
// which then stays. It reports false if none of this settles it.
func settle[T comparable](members map[T][]string, recorded, pinned T, all bool) (T, bool) {
	var zero T
	for _, v := range []T{recorded, pinned} {
		if v != zero && len(members[v]) > 0 {
			return v, true
		}
	}
	best, most, tied := zero, 0, false
	for v, names := range members {
		switch {
		case len(names) > most:
			best, most, tied = v, len(names), false
		case len(names) == most:
			tied = true
		}
	}
	switch {
	case recorded != zero && most < 2 && !all:
		return recorded, true
	case most == 0 || tied:
		return zero, false
	}
	return best, true
}

// votes lists which members have which value, in member name order:
// "nas has 10.9.0.0/24, pve1 and pi have 10.99.0.0/24".
func votes[T comparable](members map[T][]string) string {
	return votesWith(members, "has", "have")
}

func votesWith[T comparable](members map[T][]string, one, many string) string {
	type vote struct {
		v     T
		names []string
	}
	var all []vote
	for v, names := range members {
		names = slices.Clone(names)
		sort.Strings(names)
		all = append(all, vote{v, names})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].names[0] < all[j].names[0] })
	parts := make([]string, len(all))
	for i, v := range all {
		parts[i] = fmt.Sprintf("%s %s %v", andList(v.names), Plural(len(v.names), one, many), v.v)
	}
	return strings.Join(parts, ", ")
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
	named  []string                // the peers that name it, in name order
	addr   netip.Addr              // the address every peer that gives it one gives; zero if they differ
	addrs  map[netip.Addr][]string // the peers that give it an address, by address
	agreed string                  // the key every peer that names it gives, if valid
	keys   map[string][]string     // the peers that name it, by the key each gives
	shared bool                    // the agreed key is another member's too
}

// peersView finds a member in its peers' configs by the name wglink writes
// above each peer. Its address counts only if every peer that gives it one
// in the subnet gives the same one, and its key only if every peer that
// names it gives the same valid key: one peer can't decide either against
// the others. It returns nil if no peer gives the member an address.
func peersView(name string, configs map[string]wgconf.Interface, subnet netip.Prefix) *peerView {
	pv := &peerView{keys: map[string][]string{}, addrs: map[netip.Addr][]string{}}
	for _, owner := range slices.Sorted(maps.Keys(configs)) {
		if owner == name {
			continue
		}
		for _, p := range configs[owner].Peers {
			if p.Name != name {
				continue
			}
			if !slices.Contains(pv.named, owner) {
				pv.named = append(pv.named, owner)
			}
			key := p.PublicKey
			if !wgconf.ValidKey(key) {
				key = ""
			}
			if !slices.Contains(pv.keys[key], owner) {
				pv.keys[key] = append(pv.keys[key], owner)
			}
			for _, a := range p.AllowedIPs {
				if a.IsSingleIP() && state.CheckAddr(subnet, a.Addr()) == nil && !slices.Contains(pv.addrs[a.Addr()], owner) {
					pv.addrs[a.Addr()] = append(pv.addrs[a.Addr()], owner)
				}
			}
		}
	}
	if len(pv.addrs) == 0 {
		return nil
	}
	if len(pv.addrs) == 1 {
		for a := range pv.addrs {
			pv.addr = a
		}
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
		return fmt.Sprintf("%s %s it no valid key", andList(whose), Plural(len(owners), "config gives", "configs give"))
	}
	var parts []string
	groups := slices.Sorted(maps.Keys(pv.keys))
	sort.Slice(groups, func(i, j int) bool { return pv.keys[groups[i]][0] < pv.keys[groups[j]][0] })
	for _, k := range groups {
		owners := pv.keys[k]
		what := "no valid key"
		if k != "" {
			what = shortKey(k)
		}
		parts = append(parts, fmt.Sprintf("%s %s %s", andList(owners), Plural(len(owners), "gives", "give"), what))
	}
	return "its peers' configs disagree about its key: " + strings.Join(parts, ", ")
}
