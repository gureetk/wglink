package engine

import (
	"fmt"
	"net/netip"

	"github.com/gureetk/wglink/internal/ipam"
	"github.com/gureetk/wglink/internal/node"
)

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
