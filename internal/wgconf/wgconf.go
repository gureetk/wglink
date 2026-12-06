// Package wgconf renders and parses wg-quick configs.
//
// Rendered configs never contain secrets: the node inserts its private key
// after [Interface], and replaces "PresharedKey = @peer" with the shared key.
package wgconf

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// MarkerPrefix starts the first line of every config wglink writes.
const MarkerPrefix = "# Managed by wglink"

// Interface is one wg-quick interface.
type Interface struct {
	Network    string // from the marker line
	Addresses  []netip.Prefix
	ListenPort uint16
	MTU        int
	Forward    bool // pass traffic between peers, as a hub does
	// ForwardHooks has wg-quick turn forwarding on, with ForwardHook and
	// Forward6Hook, for configs that are loaded without wglink (exports).
	// Otherwise a hub's config holds HubLine and the node turns forwarding
	// on outside wg-quick. Configs written by wglink 0.4 and earlier parse
	// with it set.
	ForwardHooks bool
	Peers        []Peer

	// From a config's text, for Compare; Render takes neither. Forward6Hook:
	// it has Forward6Hook. Unwritten: how many lines of its [Interface]
	// section aren't ones wglink writes there, such as a PreUp, DNS or
	// Table line, a PostUp other than the forwarding hooks, Forward6Hook
	// without the IPv4 hook and an IPv6 address, or a line Public hid.
	// wg-quick reads those settings only when the interface starts.
	Forward6Hook bool
	Unwritten    int
}

// HubLine marks a hub's config. wg-quick ignores it. Where AppArmor confines
// wg-quick, as on Ubuntu 26.04, its hooks can't write to /proc/sys, so the
// node turns forwarding on itself (see the node package's write script).
const HubLine = "# Hub: wglink turns on forwarding for this interface, outside wg-quick."

// ForwardHook turns on IPv4 forwarding for the interface alone when it comes
// up, so a hub can pass traffic between its peers.
const ForwardHook = "echo 1 > /proc/sys/net/ipv4/conf/%i/forwarding"

// Forward6Hook does the same for IPv6 on kernels that can (Linux 6.17 and
// later); older ones forward IPv6 only with net.ipv6.conf.all.forwarding.
const Forward6Hook = "if [ -e /proc/sys/net/ipv6/conf/%i/force_forwarding ]; then echo 1 > /proc/sys/net/ipv6/conf/%i/force_forwarding; fi"

// Peer is one [Peer] section.
type Peer struct {
	Name         string // from the comment line after [Peer]
	PublicKey    string
	PresharedKey bool // rendered as a placeholder the node fills in
	AllowedIPs   []netip.Prefix
	Endpoint     string // host:port; empty when the peer can't be dialed
	Keepalive    int
}

// Marker returns the first line of a config for network.
func Marker(network string) string {
	return fmt.Sprintf("%s (network %s). Edits here are replaced on the next apply.", MarkerPrefix, network)
}

// Render returns the config text with no private or preshared keys.
func Render(i Interface) []byte {
	var b bytes.Buffer
	fmt.Fprintln(&b, Marker(i.Network))
	fmt.Fprintln(&b, "[Interface]")
	fmt.Fprintf(&b, "Address = %s\n", JoinPrefixes(i.Addresses))
	if i.ListenPort != 0 {
		fmt.Fprintf(&b, "ListenPort = %d\n", i.ListenPort)
	}
	if i.MTU != 0 {
		fmt.Fprintf(&b, "MTU = %d\n", i.MTU)
	}
	switch {
	case i.Forward && i.ForwardHooks:
		fmt.Fprintf(&b, "PostUp = %s\n", ForwardHook)
		if i.HasIPv6() {
			fmt.Fprintf(&b, "PostUp = %s\n", Forward6Hook)
		}
	case i.Forward:
		fmt.Fprintln(&b, HubLine)
	}
	peers := slices.Clone(i.Peers)
	slices.SortFunc(peers, func(a, b Peer) int { return strings.Compare(a.Name, b.Name) })
	for _, p := range peers {
		fmt.Fprintln(&b)
		fmt.Fprintln(&b, "[Peer]")
		fmt.Fprintf(&b, "# %s\n", p.Name)
		fmt.Fprintf(&b, "PublicKey = %s\n", p.PublicKey)
		if p.PresharedKey {
			fmt.Fprintf(&b, "PresharedKey = @%s\n", p.Name)
		}
		fmt.Fprintf(&b, "AllowedIPs = %s\n", JoinPrefixes(p.AllowedIPs))
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "Endpoint = %s\n", p.Endpoint)
		}
		if p.Keepalive != 0 {
			fmt.Fprintf(&b, "PersistentKeepalive = %d\n", p.Keepalive)
		}
	}
	return b.Bytes()
}

// HasIPv6 reports whether the interface has an IPv6 address.
func (i Interface) HasIPv6() bool {
	return slices.ContainsFunc(i.Addresses, func(p netip.Prefix) bool { return p.Addr().Is6() })
}

// JoinPrefixes is ps as a list in the form configs hold it: "a, b".
func JoinPrefixes(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ", ")
}

// HiddenLine stands in, in a config's public form, for each line that
// isn't one wglink writes, in the form it writes it. What the line holds
// stays on the node, but an edit still changes the config's hash.
const HiddenLine = "# (wglink hid a line here that it did not write)"

// The lines Public keeps, besides blank lines, section headers, HubLine,
// the forwarding hooks and the second line of an export, which it compares
// whole. lib.sh's public function has the same rules; keep them in step.
var (
	// The first line: the marker, or the first line of an export.
	firstLine = regexp.MustCompile(`^# (Managed by wglink [(]network [a-z0-9-]+[)][.] Edits here are replaced on the next apply[.]|Exported by wglink for [a-z0-9-]+ [(]network [a-z0-9-]+[)][.] wglink can't update this copy;)$`)
	// A peer's name, on the line after [Peer].
	peerName = regexp.MustCompile(`^# [a-z][a-z0-9-]*$`)
	// The settings wglink writes, with values in the form it writes them.
	setting = regexp.MustCompile(`^((Address|AllowedIPs) = ` + prefixList + `|(ListenPort|MTU|PersistentKeepalive) = [0-9]+|Endpoint = ([A-Za-z0-9._-]+|[[][0-9A-Fa-f:.]+[]]):[0-9]+)$`)
	// A public key: 44 characters of base64.
	publicKey = regexp.MustCompile(`^PublicKey = [A-Za-z0-9+/]+=$`)
)

const prefixList = `([0-9a-f.:]+/[0-9]+(, [0-9a-f.:]+/[0-9]+)*)?`

// Public returns the form of a config a node sends: only the lines wglink
// writes, in the form it writes them. The private key wglink's node script
// puts after [Interface] is left out, the value of each "PresharedKey = "
// line becomes "(set)", and every other line becomes HiddenLine: comments
// and settings wglink doesn't write, and its own lines written another way,
// such as with a comment after the value, other spacing or case, a CR, or
// a byte that isn't printable ASCII. Every line ends in a newline. lib.sh's
// public function does the same, so hashes compare equal.
func Public(text []byte) []byte {
	if len(text) == 0 {
		return nil
	}
	lines := strings.Split(strings.TrimSuffix(string(text), "\n"), "\n")
	var b strings.Builder
	prev := ""
	for n, line := range lines {
		after := prev
		prev = line
		switch {
		case line == "" || line == "[Interface]" || line == "[Peer]" || line == HubLine || line == exportEnd ||
			line == "PostUp = "+ForwardHook || line == "PostUp = "+Forward6Hook:
		case n == 0 && firstLine.MatchString(line):
		case after == "[Peer]" && len(line) <= 34 && peerName.MatchString(line):
		case after == "[Interface]" && strings.HasPrefix(line, "PrivateKey = "):
			continue
		case strings.HasPrefix(line, "PresharedKey = "):
			line = "PresharedKey = (set)"
		case setting.MatchString(line), len(line) == 56 && publicKey.MatchString(line):
		default:
			line = HiddenLine
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// exportEnd is the second line of an exported config.
const exportEnd = "# export again when wglink plan says so."

// Hash identifies a config by its public form.
func Hash(text []byte) string {
	sum := sha256.Sum256(Public(text))
	return hex.EncodeToString(sum[:])
}

// IsManaged reports whether text starts with wglink's marker.
func IsManaged(text []byte) bool { return bytes.HasPrefix(text, []byte(MarkerPrefix)) }

var markerNetwork = regexp.MustCompile(`^# Managed by wglink \(network ([a-z0-9-]+)\)`)

// Parse reads a wg-quick config. Keys are case-insensitive, as in wg-quick.
func Parse(text []byte) (Interface, error) {
	var i Interface
	var peer *Peer
	section := ""
	sc := bufio.NewScanner(bytes.NewReader(text))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if n == 1 {
			if m := markerNetwork.FindStringSubmatch(line); m != nil {
				i.Network = m[1]
			}
		}
		switch {
		case line == "":
			continue
		case line == HiddenLine:
			// Not a peer's name. In [Interface], a line Public hid can be
			// any wg-quick setting.
			if section == "interface" {
				i.Unwritten++
			}
			continue
		case strings.HasPrefix(line, "#"):
			if section == "interface" && line == HubLine {
				i.Forward = true
			}
			if peer != nil && peer.Name == "" && peer.PublicKey == "" {
				peer.Name = strings.TrimSpace(strings.TrimPrefix(line, "#"))
			}
			continue
		case strings.EqualFold(line, "[Interface]"):
			section, peer = "interface", nil
			continue
		case strings.EqualFold(line, "[Peer]"):
			i.Peers = append(i.Peers, Peer{})
			peer, section = &i.Peers[len(i.Peers)-1], "peer"
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return i, fmt.Errorf("line %d: want key = value", n)
		}
		key, val = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(val)
		// wg-quick drops everything after #; keys are base64 and never contain it.
		if j := strings.Index(val, "#"); j >= 0 {
			val = strings.TrimSpace(val[:j])
		}
		var err error
		switch section {
		case "interface":
			err = i.set(key, val)
		case "peer":
			err = peer.set(key, val)
		default:
			err = fmt.Errorf("%s outside a section", key)
		}
		if err != nil {
			return i, fmt.Errorf("line %d: %w", n, err)
		}
	}
	// Render writes the IPv6 hook only with the IPv4 one, for an
	// interface with an IPv6 address. (One that is missing then is for
	// Compare.)
	if i.Forward6Hook && !(i.ForwardHooks && i.HasIPv6()) {
		i.Unwritten++
	}
	return i, sc.Err()
}

func (i *Interface) set(key, val string) error {
	switch key {
	case "address":
		ps, err := parsePrefixes(val, false)
		i.Addresses = append(i.Addresses, ps...)
		return err
	case "listenport":
		n, err := strconv.ParseUint(val, 10, 16)
		i.ListenPort = uint16(n)
		return err
	case "mtu":
		n, err := strconv.Atoi(val)
		i.MTU = n
		return err
	case "postup":
		switch val {
		case ForwardHook:
			i.Forward, i.ForwardHooks = true, true
		case Forward6Hook:
			i.Forward6Hook = true
		default:
			i.Unwritten++
		}
	case "privatekey":
		// The node fills it in; the probe says whether it is there and
		// valid (CF-22).
	default:
		// DNS, Table, PreUp, SaveConfig and the like, and FwMark.
		i.Unwritten++
	}
	return nil
}

func (p *Peer) set(key, val string) error {
	switch key {
	case "publickey":
		p.PublicKey = val
	case "presharedkey":
		p.PresharedKey = val != ""
	case "allowedips":
		ps, err := parsePrefixes(val, true)
		p.AllowedIPs = append(p.AllowedIPs, ps...)
		return err
	case "endpoint":
		p.Endpoint = val
	case "persistentkeepalive":
		if val == "off" {
			return nil
		}
		n, err := strconv.Atoi(val)
		p.Keepalive = n
		return err
	}
	return nil
}

// parsePrefixes parses "a/b, c/d"; bare addresses become host prefixes.
func parsePrefixes(s string, mask bool) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if !strings.Contains(f, "/") {
			a, err := netip.ParseAddr(f)
			if err != nil {
				return out, err
			}
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return out, err
		}
		if mask {
			p = p.Masked()
		}
		out = append(out, p)
	}
	return out, nil
}
