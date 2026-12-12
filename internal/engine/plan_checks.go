package engine

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/wgconf"
)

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
			if mp.forwardOnly {
				// Turning forwarding on can't cut wglink off; nothing undoes it.
				continue
			}
			if _, confirm := s.confirmer(mp.Node); !confirm {
				continue
			}
			if s.canRevert(p, mp.Node) {
				// Said with and without --adopt: it is what --adopt means
				// here, and the plan is where its user decides.
				if replacesRunning(mp.was) {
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

// checkSSHPath warns about an SSH node that wglink reaches at an address
// inside the subnet of a network this plan changes on it. The connection
// then runs through the tunnel being changed, and a change that needs both
// ends to move together, a new key or address above all, cuts it: the end
// written first can't talk to the other. With the node's timer, the apply
// can't confirm the change and the timer undoes it, a minute later, at
// every attempt; without one, nothing undoes it.
//
// It looks at the changes to an interface that exists (Live and Restart): a
// new interface, or one that is down, has no connection running through it
// yet; nor does turning a hub's forwarding on alone, which changes no
// address, route or key. Only a host that is an address counts, as ssh -G
// gives it: a name might resolve into the tunnel, but looking names up is
// not the plan's business. A subnet that is changing counts under the state file's old
// value as well as the new one.
func (s *Session) checkSSHPath(ctx context.Context, p *Plan) {
	type change struct {
		np *NetPlan
		mp *MemberPlan
	}
	var changes []change
	var ssh []string
	for _, np := range p.Networks {
		for _, mp := range np.Members {
			if mp.Action != Live && mp.Action != Restart || mp.forwardOnly {
				continue
			}
			if _, isSSH := s.confirmer(mp.Node); isSSH {
				changes = append(changes, change{np, mp})
				if !slices.Contains(ssh, mp.Node) {
					ssh = append(ssh, mp.Node)
				}
			}
		}
	}
	hosts := map[string]netip.Addr{}
	var mu sync.Mutex
	s.each(ctx, ssh, func(ctx context.Context, name string) error {
		h, ok := s.sshHost(ctx, name)
		if !ok {
			return nil
		}
		// With a zone, as for a link-local address, or as an IPv4 address in
		// IPv6's form, a subnet wouldn't contain it as it is.
		if a, err := netip.ParseAddr(h); err == nil {
			mu.Lock()
			hosts[name] = a.WithZone("").Unmap()
			mu.Unlock()
		}
		return nil
	})
	for _, c := range changes {
		host, ok := hosts[c.mp.Node]
		if !ok {
			continue
		}
		subnets := []netip.Prefix{c.np.Subnet, c.np.Subnet6}
		if sn := s.State.Networks[c.np.Name]; sn != nil {
			subnets = append(subnets, sn.Subnet, sn.Subnet6)
		}
		i := slices.IndexFunc(subnets, func(sub netip.Prefix) bool { return sub.Contains(host) })
		if i < 0 {
			continue
		}
		lead := fmt.Sprintf("%s: wglink reaches it at %s, an address in %s's subnet %s, so a change to %s there can cut wglink off from it", c.mp.Node, host, c.np.Name, subnets[i], c.np.Iface)
		var tail string
		switch {
		case p.opts.NoRevert:
			tail = ", and with --no-revert nothing undoes the change"
		case !s.canRevert(p, c.mp.Node):
			tail = fmt.Sprintf(", and as %s has no systemd, nothing there undoes the change", c.mp.Node)
		default:
			tail = fmt.Sprintf(". The apply then can't confirm the change, and %s undoes it within %s", c.mp.Node, s.RevertAfter)
		}
		p.warn("%s%s. Point the node's ssh: at an address that doesn't depend on this tunnel, such as its LAN address, before you change it", lead, tail)
	}
}

// checkWGPorts reports the nodes where wg couldn't list its interfaces'
// ports, as under Ubuntu 26.04's AppArmor profile where /run/wireguard
// exists. Which UDP ports there are wglink's own is then unknown, and used
// leaves the node's ports out of the plan. Taking them all for someone
// else's, as wglink did, made a port wglink's own interface holds "already
// in use", which sent the reader after a clash that wasn't there.
func (s *Session) checkWGPorts(p *Plan) {
	for _, name := range slices.Sorted(maps.Keys(p.facts)) {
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
			p.warn("%s routes %s for the others, but IP forwarding is off there; turn it on with \"sysctl -w net.ipv4.ip_forward=1\" and keep it in /etc/sysctl.d/", m.Name, wgconf.JoinPrefixes(v4))
		}
		if f != nil && len(v6) > 0 && !f.Forward6 {
			p.warn("%s routes %s for the others, but IPv6 forwarding is off there; turn it on with \"sysctl -w net.ipv6.conf.all.forwarding=1\" and keep it in /etc/sysctl.d/", m.Name, wgconf.JoinPrefixes(v6))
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

// checkNodes reports missing tools, missing privileges and other trouble.
func (s *Session) checkNodes(p *Plan, members map[string]bool) {
	for _, name := range slices.Sorted(maps.Keys(members)) {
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
