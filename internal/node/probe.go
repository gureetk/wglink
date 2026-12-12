package node

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/gureetk/wglink/internal/sanitize"
	"github.com/gureetk/wglink/internal/wgconf"
)

// Facts is what Probe learns about a node.
type Facts struct {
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
	// WGPortsKnown: wg listed its interfaces' ports, so WGPorts is all of
	// them. Without wg, or where wg can't list its interfaces, WGPorts is
	// empty and says nothing: any port in UDPPorts can be a WireGuard
	// interface's, wglink's own included.
	WGPortsKnown bool
	Managed      map[string]string // interface -> network, for configs wglink wrote
	// OtherLinks names the configs in Managed whose name is that of a link
	// that isn't a WireGuard interface: Remove deletes such a config and
	// leaves the link as it is.
	OtherLinks map[string]bool
	Ifaces     map[string]*Iface // the interfaces asked about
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

// LinkKind says what a link is, going by the interfaces wg lists.
type LinkKind int

const (
	// LinkUnknown: the node couldn't tell, because it has no wg or wg
	// couldn't list its interfaces. wglink then treats the link as not
	// its own.
	LinkUnknown LinkKind = iota
	LinkWireGuard
	LinkOther // some other kind, such as the machine's own eth0
)

// Pending says whether a change to an interface still waits for its
// confirmation: Write made it with Revert set, and since then neither
// Confirm nor the node's timer has settled it.
type Pending int

const (
	NotPending Pending = iota
	// PendingArmed: the node's timer is running, or its script is at work,
	// so the node undoes the change by itself unless Confirm comes first.
	PendingArmed
	// PendingStale: the timer is gone, as after the node restarted, so
	// the change stays, unconfirmed, until the next Write or Confirm.
	PendingStale
)

// PendingLoad says whether the config of a change that waits (Pending) is
// what its interface runs, as Write notes it in the change's pending file
// on the node.
type PendingLoad int

const (
	// NotLoaded: nothing says the config was loaded. A write cut off
	// between putting the config in place and loading it leaves it so, as
	// does one cut off before it noted the load, and a pending file that an
	// older wglink wrote or that holds anything else reads this way too.
	// The interface may still run the config from before the change.
	NotLoaded PendingLoad = iota
	// Loaded: the write loaded the config it put in place, and then its
	// confirmation failed or it was cut off.
	Loaded
	// LoadsLive: not loaded, but the write was a live one, planned over
	// the config before it: loading this one live brings the interface to
	// it.
	LoadsLive
)

// Iface is what Probe saw for one interface.
type Iface struct {
	Conf   ConfState
	Config []byte // public form: no private key, preshared keys masked
	PubKey string // from the key file
	// KeyFileBad: the key file is there, but wg reads no key from it, as
	// after a hand edit. The probe sends "@pub" with nothing after it
	// then, and no "@pub" line for a key file that is gone or empty.
	KeyFileBad bool
	// Up: a link with the interface's name exists, of whatever kind; Link
	// says which. Only a WireGuard link can be wglink's.
	Up   bool
	Link LinkKind
	// The public keys of the private key in the config file and of the
	// running interface; either can lag behind the key file.
	ConfPub, LivePub string
	// ConfKeyBad is "missing" when a config wglink wrote has no private
	// key, and "invalid" when it has one wg can't read. Either way ConfPub
	// is empty. The node reports it only while the key file is there.
	ConfKeyBad string
	// LiveKeyless: the running interface has no private key at all.
	LiveKeyless bool
	// ConfPort is the listen port the config file names, of a config
	// wglink wrote or not; 0 if it names none. wireguard-go on a host
	// without IPv6 reports port 0 for a running interface, and the plan
	// takes this one then.
	ConfPort uint16
	// BadKeys names where the node sent something that isn't a valid
	// public key: "key file", "config" or "running interface". Probe leaves
	// those keys empty; the plan refuses to go on.
	BadKeys []string
	// Hashes of preshared keys by peer name: in their files, and as the
	// config file has them.
	PSKFile, PSKConf map[string]string
	// Pending: the config on the node is one an apply wrote and couldn't
	// confirm.
	Pending Pending
	// PendingLoad: for a change that waits, whether its config was loaded.
	PendingLoad PendingLoad
	// Forwarding says, by address family ("ipv4", "ipv6"), whether the
	// interface forwards what arrives on it, as the node read it from the
	// files Write turns a hub's forwarding on with. A family missing here is
	// ForwardUnknown: the link is down, the kernel has no such switch for
	// it (IPv6 before Linux 6.17), or the node sent something else.
	Forwarding map[string]Forwarding
}

// Forwarding is whether an interface forwards one address family.
type Forwarding int

const (
	// ForwardUnknown: the node didn't say, or said something other than
	// the kernel's 0 or 1. wglink changes nothing it can't read.
	ForwardUnknown Forwarding = iota
	ForwardOff
	ForwardOn
)

// setForwarding records "FAMILY STATE", as the scripts' forwarding
// function prints it, in m. Only "ipv4" and "ipv6" are families, and only
// "0" and "1" states; anything else is ForwardUnknown, also when the node
// reports a family twice with two states.
func setForwarding(m map[string]Forwarding, arg string) {
	family, state, _ := strings.Cut(arg, " ")
	if family != "ipv4" && family != "ipv6" {
		return
	}
	v := map[string]Forwarding{"0": ForwardOff, "1": ForwardOn}[state]
	if old, seen := m[family]; seen && old != v {
		v = ForwardUnknown
	}
	m[family] = v
}

// StaleKey reports whether the config file or the running interface still
// uses an older key than the key file, or the config file has none that wg
// can read.
func (i *Iface) StaleKey() bool {
	return i.PubKey != "" && (i.ConfKeyBad != "" || i.ConfPub != "" && i.ConfPub != i.PubKey || i.Up && (i.LiveKeyless || i.LivePub != "" && i.LivePub != i.PubKey))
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
	f := &Facts{UID: -1, Have: map[string]bool{}, WGPorts: map[string]uint16{}, Managed: map[string]string{}, OtherLinks: map[string]bool{}, Ifaces: map[string]*Iface{}}
	var cur *Iface
	sawEnd := false
	var err error
	for _, d := range parse(out) {
		switch d.key {
		case "uid":
			f.UID = parseUID(d.arg)
		case "os":
			f.OS = sanitize.Line(d.arg)
		case "have":
			f.Have[sanitize.Line(d.arg)] = true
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
			f.Managed[sanitize.Line(iface)] = sanitize.Line(network)
		case "otherlink":
			f.OtherLinks[sanitize.Line(d.arg)] = true
		case "iface":
			cur = &Iface{PSKFile: map[string]string{}, PSKConf: map[string]string{}, Forwarding: map[string]Forwarding{}}
			f.Ifaces[sanitize.Line(d.arg)] = cur
		case "conf":
			// Anything else must not read as "no config", for which wglink
			// plans a new interface.
			state, ok := map[string]ConfState{"managed": ConfManaged, "unmanaged": ConfUnmanaged}[d.arg]
			if !ok {
				return nil, fmt.Errorf("unknown config state %q", sanitize.Line(d.arg))
			}
			if cur != nil {
				cur.Conf = state
			}
		case "pub":
			if cur != nil {
				cur.KeyFileBad = d.arg == ""
				cur.setKey(&cur.PubKey, "key file", d.arg)
			}
		case "up":
			if cur != nil {
				cur.Up = true
			}
		case "link":
			// Anything but these two reads as LinkUnknown, which wglink
			// won't touch.
			if cur != nil {
				cur.Link = map[string]LinkKind{"wireguard": LinkWireGuard, "other": LinkOther}[d.arg]
			}
		case "pending":
			// Anything but "armed" reads as the case nothing will undo.
			if cur != nil {
				cur.Pending = PendingStale
				if d.arg == "armed" {
					cur.Pending = PendingArmed
				}
			}
		case "forwarding":
			if cur != nil {
				setForwarding(cur.Forwarding, d.arg)
			}
		case "pendingload":
			// Anything but the two words reads as not loaded, for which
			// the plan restarts.
			if cur != nil {
				cur.PendingLoad = map[string]PendingLoad{"loaded": Loaded, "live": LoadsLive}[d.arg]
			}
		case "confpub":
			if cur != nil {
				cur.setKey(&cur.ConfPub, "config", d.arg)
			}
		case "confkey":
			// Anything but "missing" reads as a key that can't be read,
			// which the config needs written again all the same.
			if cur != nil {
				cur.ConfKeyBad = "invalid"
				if d.arg == "missing" {
					cur.ConfKeyBad = "missing"
				}
			}
		case "confport":
			// A port number of at most five digits, or none.
			if p, err := strconv.ParseUint(d.arg, 10, 16); cur != nil && err == nil && len(d.arg) <= 5 && p >= 1 {
				cur.ConfPort = uint16(p)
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
			// A preshared key's SHA-256, as sha256sum prints it. These
			// can reach the state file, so anything else counts as no
			// hash, as from a node without sha256sum.
			if peer, hash, ok := strings.Cut(d.arg, " "); cur != nil && ok && isSHA256(hash) {
				map[string]map[string]string{"pskfile": cur.PSKFile, "pskconf": cur.PSKConf}[d.key][sanitize.Line(peer)] = hash
			}
		case "section":
			switch d.arg {
			case "addr":
				if f.Addrs, err = parseAddrs(d.raw); err != nil {
					return nil, fmt.Errorf("addresses: %w", err)
				}
			case "route":
				if f.Routes, err = parseRoutes(d.raw); err != nil {
					return nil, fmt.Errorf("routes: %w", err)
				}
			case "udp":
				if f.UDPPorts, err = parseUDP(d.raw); err != nil {
					return nil, fmt.Errorf("UDP ports: %w", err)
				}
			case "wgports":
				ls, err := lines(d.raw)
				if err != nil {
					return nil, fmt.Errorf("WireGuard ports: %w", err)
				}
				f.WGPortsKnown = true
				for _, l := range ls {
					fields := strings.Fields(l)
					if len(fields) == 2 {
						if p, err := strconv.ParseUint(fields[1], 10, 16); err == nil {
							f.WGPorts[sanitize.Line(fields[0])] = uint16(p)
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

// maxLine is the longest line lines reads. Lines of command output are
// short, but one can be long and honest, such as a peer's allowed IPs in
// wg's dump, which for 3,000 routes passes bufio's default of 64 KiB.
// All of a node's output is capped at runner.MaxStdout anyway.
const maxLine = 1 << 20

// lines splits a section of command output into lines. A line longer than
// maxLine is an error: the section can't be read whole, and a section read
// only up to there would look complete.
func lines(b []byte) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, maxLine)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("line %d is longer than %d KiB", len(out)+1, maxLine>>10)
		}
		return nil, err
	}
	return out, nil
}

// parseAddrs reads "ip -o addr show" lines such as
// "2: eth0    inet 192.168.1.10/24 brd 192.168.1.255 scope global eth0".
func parseAddrs(raw []byte) ([]Addr, error) {
	ls, err := lines(raw)
	if err != nil {
		return nil, err
	}
	var out []Addr
	for _, l := range ls {
		f := strings.Fields(l)
		if len(f) < 4 || (f[2] != "inet" && f[2] != "inet6") {
			continue
		}
		iface, _, _ := strings.Cut(f[1], "@")
		if p, ok := parseAddr(f[3]); ok {
			out = append(out, Addr{Iface: sanitize.Line(iface), Prefix: p})
		}
	}
	return out, nil
}

// Route types that describe local addresses, which parseAddrs already covers.
var skipRouteTypes = map[string]bool{"local": true, "broadcast": true, "anycast": true, "multicast": true, "nat": true}

// Route types that come before the destination.
var routeTypes = map[string]bool{"unicast": true, "unreachable": true, "prohibit": true, "blackhole": true, "throw": true}

// parseRoutes reads "ip -o route show table all" lines.
func parseRoutes(raw []byte) ([]Route, error) {
	ls, err := lines(raw)
	if err != nil {
		return nil, err
	}
	var out []Route
	for _, l := range ls {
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
				r.Dev = sanitize.Line(f[i+1])
			case "table":
				r.Table = sanitize.Line(f[i+1])
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// parseUDP reads local ports from /proc/net/udp and udp6.
func parseUDP(raw []byte) ([]uint16, error) {
	ls, err := lines(raw)
	if err != nil {
		return nil, err
	}
	seen := map[uint16]bool{}
	var out []uint16
	for _, l := range ls {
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
	return out, nil
}

// isSHA256 reports whether s is a SHA-256 as sha256sum and wgconf.PSKHash
// print it: 64 lower-case hexadecimal digits.
func isSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
