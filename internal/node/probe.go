package node

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/gureetk/wglink/internal/wgconf"
)

// Facts is what Probe learns about a node.
type Facts struct {
	Hostname string
	// UID is the user id scripts run as, or -1 if the node didn't report
	// one that reads as a number, so that only a plain 0 counts as root.
	UID      int
	OS       string // ID from /etc/os-release
	Have     map[string]bool
	Systemd  bool
	Module   bool // /sys/module/wireguard exists
	Forward4 bool
	Forward6 bool
	// Forward6Iface: the kernel can forward IPv6 on one interface alone.
	Forward6Iface bool
	Addrs         []Addr
	Routes        []Route
	UDPPorts      []uint16
	WGPorts       map[string]uint16 // listen port per WireGuard interface
	Managed       map[string]string // interface -> network, for configs wglink wrote
	Ifaces        map[string]*Iface // the interfaces asked about
}

// Addr is an address on an interface.
type Addr struct {
	Iface  string
	Prefix netip.Prefix
}

// Route is a route from any table.
type Route struct {
	Prefix netip.Prefix
	Dev    string
	Table  string
}

// ConfState says whether a config file exists and who wrote it.
type ConfState int

const (
	ConfNone ConfState = iota
	ConfManaged
	ConfUnmanaged
)

// Iface is what Probe saw for one interface.
type Iface struct {
	Conf   ConfState
	Config []byte // public form: no private key, preshared keys masked
	PubKey string // from the key file
	Up     bool
	// The public keys of the private key in the config file and of the
	// running interface; either can lag behind the key file.
	ConfPub, LivePub string
	// LiveKeyless: the running interface has no private key at all.
	LiveKeyless bool
	// BadKeys names where the node sent something that isn't a valid
	// public key: "key file", "config" or "running interface". Probe leaves
	// those keys empty; the plan refuses to go on.
	BadKeys []string
	// Hashes of preshared keys by peer name: in their files, and as the
	// config file has them.
	PSKFile, PSKConf map[string]string
}

// StaleKey reports whether the config file or the running interface still
// uses an older key than the key file.
func (i *Iface) StaleKey() bool {
	return i.PubKey != "" && (i.ConfPub != "" && i.ConfPub != i.PubKey || i.Up && (i.LiveKeyless || i.LivePub != "" && i.LivePub != i.PubKey))
}

// setKey records a public key the node reported: empty means it has none,
// and anything else must be a valid key, or it is dropped and named in
// BadKeys.
func (i *Iface) setKey(dst *string, where, key string) {
	switch {
	case key == "":
		*dst = ""
	case wgconf.ValidKey(key):
		*dst = key
	default:
		*dst = ""
		if !slices.Contains(i.BadKeys, where) {
			i.BadKeys = append(i.BadKeys, where)
		}
	}
}

// Probe gathers facts, including details for the given interfaces.
func (n Node) Probe(ctx context.Context, ifaces []string) (*Facts, error) {
	if err := checkIfaces(ifaces); err != nil {
		return nil, err
	}
	out, err := n.run(ctx, "probe", map[string]string{"WG_IFACES": strings.Join(ifaces, " ")})
	if err != nil {
		return nil, err
	}
	f, err := parseProbe(out)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", n.Runner, err)
	}
	return f, nil
}

func parseProbe(out []byte) (*Facts, error) {
	f := &Facts{UID: -1, Have: map[string]bool{}, WGPorts: map[string]uint16{}, Managed: map[string]string{}, Ifaces: map[string]*Iface{}}
	var cur *Iface
	sawEnd := false
	for _, d := range parse(out) {
		switch d.key {
		case "hostname":
			f.Hostname = d.arg
		case "uid":
			f.UID = parseUID(d.arg)
		case "os":
			f.OS = d.arg
		case "have":
			f.Have[d.arg] = true
		case "service":
			f.Systemd = d.arg == "systemd"
		case "module":
			f.Module = true
		case "forward4":
			f.Forward4 = d.arg == "1"
		case "forward6":
			f.Forward6 = d.arg == "1"
		case "forward6iface":
			f.Forward6Iface = true
		case "managed":
			iface, network, _ := strings.Cut(d.arg, " ")
			f.Managed[iface] = network
		case "iface":
			cur = &Iface{PSKFile: map[string]string{}, PSKConf: map[string]string{}}
			f.Ifaces[d.arg] = cur
		case "conf":
			if cur != nil {
				cur.Conf = map[string]ConfState{"managed": ConfManaged, "unmanaged": ConfUnmanaged}[d.arg]
			}
		case "pub":
			if cur != nil {
				cur.setKey(&cur.PubKey, "key file", d.arg)
			}
		case "up":
			if cur != nil {
				cur.Up = true
			}
		case "confpub":
			if cur != nil {
				cur.setKey(&cur.ConfPub, "config", d.arg)
			}
		case "livepub":
			// wg prints "(none)" for an interface without a private key.
			if cur != nil {
				cur.LiveKeyless = d.arg == "(none)"
				if !cur.LiveKeyless {
					cur.setKey(&cur.LivePub, "running interface", d.arg)
				}
			}
		case "pskfile", "pskconf":
			if peer, hash, ok := strings.Cut(d.arg, " "); cur != nil && ok {
				map[string]map[string]string{"pskfile": cur.PSKFile, "pskconf": cur.PSKConf}[d.key][peer] = hash
			}
		case "section":
			switch d.arg {
			case "addr":
				f.Addrs = parseAddrs(d.raw)
			case "route":
				f.Routes = parseRoutes(d.raw)
			case "udp":
				f.UDPPorts = parseUDP(d.raw)
			case "wgports":
				for _, l := range lines(d.raw) {
					fields := strings.Fields(l)
					if len(fields) == 2 {
						if p, err := strconv.ParseUint(fields[1], 10, 16); err == nil {
							f.WGPorts[fields[0]] = uint16(p)
						}
					}
				}
			case "config":
				if cur != nil {
					cur.Config = d.raw
				}
			}
		case "end":
			sawEnd = true
		}
	}
	if !sawEnd {
		return nil, fmt.Errorf("probe output ended early")
	}
	return f, nil
}

// parseUID reads what "id -u" printed: decimal digits that fit a uid_t, or
// else -1, so that a missing or garbled value never reads as root.
// ParseUint in base 10 takes no sign, prefix, underscore or space.
func parseUID(s string) int {
	uid, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return -1
	}
	return int(uid)
}

func lines(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

// parseAddrs reads "ip -o addr show" lines such as
// "2: eth0    inet 192.168.1.10/24 brd 192.168.1.255 scope global eth0".
func parseAddrs(raw []byte) []Addr {
	var out []Addr
	for _, l := range lines(raw) {
		f := strings.Fields(l)
		if len(f) < 4 || (f[2] != "inet" && f[2] != "inet6") {
			continue
		}
		iface, _, _ := strings.Cut(f[1], "@")
		if p, ok := parseAddr(f[3]); ok {
			out = append(out, Addr{Iface: iface, Prefix: p})
		}
	}
	return out
}

// Route types that describe local addresses, which parseAddrs already covers.
var skipRouteTypes = map[string]bool{"local": true, "broadcast": true, "anycast": true, "multicast": true, "nat": true}

// Route types that come before the destination.
var routeTypes = map[string]bool{"unicast": true, "unreachable": true, "prohibit": true, "blackhole": true, "throw": true}

// parseRoutes reads "ip -o route show table all" lines.
func parseRoutes(raw []byte) []Route {
	var out []Route
	for _, l := range lines(raw) {
		f := strings.Fields(l)
		if len(f) == 0 || skipRouteTypes[f[0]] {
			continue
		}
		if routeTypes[f[0]] {
			f = f[1:]
		}
		if len(f) == 0 || f[0] == "default" {
			continue
		}
		p, ok := parseAddr(f[0])
		if !ok {
			continue
		}
		r := Route{Prefix: p.Masked()}
		for i := 1; i+1 < len(f); i++ {
			switch f[i] {
			case "dev":
				r.Dev = f[i+1]
			case "table":
				r.Table = f[i+1]
			}
		}
		out = append(out, r)
	}
	return out
}

// parseUDP reads local ports from /proc/net/udp and udp6.
func parseUDP(raw []byte) []uint16 {
	seen := map[uint16]bool{}
	var out []uint16
	for _, l := range lines(raw) {
		f := strings.Fields(l)
		if len(f) < 2 || f[0] == "sl" {
			continue
		}
		_, port, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		p, err := strconv.ParseUint(port, 16, 16)
		if err != nil || p == 0 || seen[uint16(p)] {
			continue
		}
		seen[uint16(p)] = true
		out = append(out, uint16(p))
	}
	return out
}
