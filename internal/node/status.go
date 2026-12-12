package node

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gureetk/wglink/internal/sanitize"
	"github.com/gureetk/wglink/internal/wgconf"
)

// Status is a node's live WireGuard state.
type Status struct {
	Now    time.Time // the node's clock, which handshake times follow
	Ifaces map[string]*IfaceStatus
	Pings  map[PingTarget]Ping
	// NoPing: the node has no ping, so the pings asked for weren't tried.
	NoPing bool
	// ListFailed: wg couldn't list the node's WireGuard interfaces, so a
	// status of every interface holds only those wglink wrote configs for.
	ListFailed bool
}

// IfaceStatus is one interface as wg show reports it.
type IfaceStatus struct {
	Up         bool // a link of that name is up, and isn't known to be other than WireGuard
	PublicKey  string
	ListenPort uint16
	Peers      []PeerStatus
	Config     []byte // public form of the config file; nil if there is none
	// Other: a link of that name is up, but wg doesn't list it among its
	// interfaces, so it isn't WireGuard. Up is false.
	Other bool
	// Unread: the link is up, but wg couldn't show it, so nothing about
	// its peers is known.
	Unread bool
	// Skipped: a name wglink doesn't read, such as one with "*" or a
	// leading "-", which only a status of every interface can hold.
	// Nothing about it was read.
	Skipped bool
	// Pending: a change an apply made and couldn't confirm.
	Pending Pending
	// Forwarding: whether the interface forwards, by address family, for
	// one that is up, read as the probe reads it (Iface.Forwarding).
	Forwarding map[string]Forwarding
}

// PeerStatus is one peer line from wg show dump.
type PeerStatus struct {
	PublicKey    string
	PresharedKey bool
	Endpoint     string
	AllowedIPs   []netip.Prefix
	Handshake    time.Time // zero if never
	RX, TX       uint64
	Keepalive    int
}

// Ping is the result of one ping through the tunnel.
type Ping struct {
	OK  bool
	RTT time.Duration
}

// PingTarget is an address to ping out of an interface.
type PingTarget struct {
	Iface string
	Addr  netip.Addr
}

// AllInterfaces asks Status about every WireGuard interface on the node.
var AllInterfaces = []string{"*"}

// Status reads the interfaces and pings the targets.
func (n Node) Status(ctx context.Context, ifaces []string, pings []PingTarget) (*Status, error) {
	if len(ifaces) != 1 || ifaces[0] != "*" {
		if err := checkIfaces(ifaces); err != nil {
			return nil, err
		}
	}
	var targets []string
	for _, p := range pings {
		if err := checkIfaces([]string{p.Iface}); err != nil || !p.Addr.IsValid() {
			return nil, fmt.Errorf("invalid ping target %v", p)
		}
		targets = append(targets, p.Iface+","+p.Addr.String())
	}
	out, err := n.run(ctx, "status", map[string]string{
		"WG_IFACES": strings.Join(ifaces, " "),
		"WG_PING":   strings.Join(targets, " "),
	})
	if err != nil {
		return nil, err
	}
	return parseStatus(out)
}

func parseStatus(out []byte) (*Status, error) {
	s := &Status{Ifaces: map[string]*IfaceStatus{}, Pings: map[PingTarget]Ping{}}
	sawEnd := false
	for _, d := range parse(out) {
		switch d.key {
		case "now":
			if sec, err := strconv.ParseInt(d.arg, 10, 64); err == nil {
				s.Now = time.Unix(sec, 0)
			}
		case "iface":
			name, state, _ := strings.Cut(d.arg, " ")
			name = sanitize.Line(name)
			st := &IfaceStatus{}
			switch state {
			case "up":
				st.Up = true
				if err := st.parseDump(d.raw); err != nil {
					return nil, fmt.Errorf("%s: %w", name, err)
				}
			case "unread":
				st.Up, st.Unread = true, true
			case "other":
				st.Other = true
			case "skipped":
				st.Skipped = true
			}
			s.Ifaces[name] = st
		case "config":
			if st := s.Ifaces[sanitize.Line(d.arg)]; st != nil {
				st.Config = d.raw
			}
		case "pending":
			name, state, _ := strings.Cut(d.arg, " ")
			if st := s.Ifaces[sanitize.Line(name)]; st != nil {
				switch state {
				case "armed":
					st.Pending = PendingArmed
				case "stale":
					st.Pending = PendingStale
				}
			}
		case "forwarding":
			// IFACE FAMILY STATE, for an interface that is up.
			name, rest, _ := strings.Cut(d.arg, " ")
			if st := s.Ifaces[sanitize.Line(name)]; st != nil && st.Up {
				if st.Forwarding == nil {
					st.Forwarding = map[string]Forwarding{}
				}
				setForwarding(st.Forwarding, rest)
			}
		case "noping":
			s.NoPing = true
		case "wglist":
			s.ListFailed = true
		case "ping":
			// IFACE ADDR ok RTT, or IFACE ADDR fail
			f := strings.Fields(d.arg)
			if len(f) < 3 {
				continue
			}
			a, err := netip.ParseAddr(f[1])
			if err != nil {
				continue
			}
			p := Ping{OK: f[2] == "ok"}
			if p.OK && len(f) > 3 {
				// A time that isn't one leaves the line unread, as a
				// line too short to read is.
				rtt, ok := pingTime(f[3])
				if !ok {
					continue
				}
				p.RTT = rtt
			}
			s.Pings[PingTarget{Iface: sanitize.Line(f[0]), Addr: a}] = p
		case "end":
			sawEnd = true
		}
	}
	if !sawEnd {
		return nil, fmt.Errorf("status output ended early")
	}
	return s, nil
}

// pingTime reads a round trip as status.sh prints it: milliseconds, in
// decimal digits with at most one dot, as ping prints them. Anything else,
// such as NaN, an infinity, a sign or an exponent, and a time too long for
// a time.Duration, gives false.
func pingTime(s string) (time.Duration, bool) {
	if strings.Trim(s, "0123456789.") != "" {
		return 0, false // such as NaN, Inf, -1 or 1e3, which ParseFloat takes
	}
	ms, err := strconv.ParseFloat(s, 64)
	if err != nil || ms*float64(time.Millisecond) >= math.MaxInt64 {
		return 0, false
	}
	return time.Duration(ms * float64(time.Millisecond)), true
}

// parseDump reads "wg show <iface> dump" output, with keys already masked:
// an interface line of 4 fields, then a line of 8 for each peer. Any other
// count is refused, not read with the fields shifted: "wg show all dump",
// which a link renamed to "all" would get, puts the interface's name in
// front of every line, and moves its private key to where the public key
// should be.
func (st *IfaceStatus) parseDump(raw []byte) error {
	ls, err := lines(raw)
	if err != nil {
		return fmt.Errorf("wg's dump: %w", err)
	}
	for i, l := range ls {
		f := strings.Split(l, "\t")
		if want := map[bool]int{true: 4, false: 8}[i == 0]; len(f) != want {
			return fmt.Errorf("line %d of wg's dump has %d fields, not %d", i+1, len(f), want)
		}
		if i == 0 {
			// wg prints "(none)" for an interface without a private key.
			switch {
			case f[1] == "(none)":
			case wgconf.ValidKey(f[1]):
				st.PublicKey = f[1]
			default:
				return fmt.Errorf("the interface's public key in wg's dump isn't a valid key")
			}
			p, _ := strconv.ParseUint(f[2], 10, 16)
			st.ListenPort = uint16(p)
			continue
		}
		if !wgconf.ValidKey(f[0]) {
			return fmt.Errorf("peer %d's public key in wg's dump isn't a valid key", i)
		}
		p := PeerStatus{PublicKey: f[0], PresharedKey: f[1] != "(none)"}
		if f[2] != "(none)" {
			p.Endpoint = sanitize.Line(f[2])
		}
		if f[3] != "(none)" {
			for _, a := range strings.Split(f[3], ",") {
				if pr, ok := parseAddr(a); ok {
					p.AllowedIPs = append(p.AllowedIPs, pr)
				}
			}
		}
		if hs, _ := strconv.ParseInt(f[4], 10, 64); hs > 0 {
			p.Handshake = time.Unix(hs, 0)
		}
		p.RX, _ = strconv.ParseUint(f[5], 10, 64)
		p.TX, _ = strconv.ParseUint(f[6], 10, 64)
		if f[7] != "off" {
			p.Keepalive, _ = strconv.Atoi(f[7])
		}
		st.Peers = append(st.Peers, p)
	}
	return nil
}
