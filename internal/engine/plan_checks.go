package engine

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/node"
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
