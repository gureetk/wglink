// Package state records what wglink picked and applied, so later runs keep
// the same choices and can tell what changed. It holds no secrets.
package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"github.com/gureetk/wglink/internal/atomicfile"
	"github.com/gureetk/wglink/internal/sanitize"
	"github.com/gureetk/wglink/internal/wgconf"
)

// FileName is the state file kept beside wglink.yaml.
const FileName = "wglink.state.json"

// State is the content of wglink.state.json.
type State struct {
	Version  int                 `json:"version"`
	Networks map[string]*Network `json:"networks"`

	// Dropped says which member addresses Load dropped, because their
	// network's subnet can't hold them (see DropStrayAddrs), one message
	// each, for plan to show. It isn't saved.
	Dropped []string `json:"-"`
}

// Network records one network's assignments.
type Network struct {
	Iface   string             `json:"iface,omitempty"`
	Subnet  netip.Prefix       `json:"subnet,omitzero"`
	Subnet6 netip.Prefix       `json:"subnet6,omitzero"`
	Port    uint16             `json:"port,omitempty"`
	Members map[string]*Member `json:"members"`
}

// Member records one node's place in a network.
type Member struct {
	IP     netip.Addr `json:"ip,omitzero"`
	PubKey string     `json:"pubkey,omitempty"`
	// Applied is the hash of the config last written, with secrets removed.
	Applied string `json:"applied,omitempty"`
	// PSKs, for a manual node, are hashes of the preshared keys it was
	// given by its last export, by peer.
	PSKs map[string]string `json:"psks,omitempty"`
}

// New returns an empty state.
func New() *State {
	return &State{Version: 1, Networks: map[string]*Network{}}
}

// Load reads the state in dir; a missing file gives an empty state.
func Load(dir string) (*State, error) {
	st, _, err := Read(dir)
	return st, err
}

// Read is Load, and also returns the file's content as it was read, or nil
// if there is no file, for a caller that checks later whether the file is
// still the one it read.
func Read(dir string) (*State, []byte, error) {
	path := filepath.Join(dir, FileName)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return New(), nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	st, err := Parse(path, data)
	if err != nil {
		return nil, nil, Unreadable(err)
	}
	return st, data, nil
}

// Unreadable adds, to Parse's error for a state file wglink can't read,
// what to do about it. Not for "state rebuild" itself, which goes on
// without the file.
func Unreadable(err error) error {
	return fmt.Errorf("%w; correct it, or run \"wglink state rebuild\", which keeps the file under another name and puts a new one together from the nodes", err)
}

// Parse reads a state file's content; path is for error messages.
func Parse(path string, data []byte) (*State, error) {
	st := New()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(st); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if st.Version != 1 {
		return nil, fmt.Errorf("%s: unsupported version %d (this wglink reads version 1; a newer wglink may have written the file)", path, st.Version)
	}
	if st.Networks == nil {
		st.Networks = map[string]*Network{}
	}
	for _, n := range st.Networks {
		if n != nil && n.Members == nil {
			n.Members = map[string]*Member{}
		}
	}
	st.Dropped = st.DropStrayAddrs()
	if err := st.Check(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return st, nil
}

// Check refuses values wglink never records, which later code would trip
// over or carry into configs: a null network or member, a subnet of the
// wrong family, shape or size, a member address outside its network's
// subnet or with a zone, and a public key that isn't a valid WireGuard key.
// Load and Save drop the addresses DropStrayAddrs drops before they call it.
// The error names the first network and member at fault, in name order,
// through sanitize.Line, since names in the file can be any text. It
// quotes addresses and subnets, which can only be well-formed ones, but
// never a key or a zone, which can be any text.
func (st *State) Check() error {
	for _, key := range slices.Sorted(maps.Keys(st.Networks)) {
		n, name := st.Networks[key], sanitize.Line(key)
		if n == nil {
			return fmt.Errorf("network %s: null instead of a network", name)
		}
		// The interface name goes into file names and commands on the
		// nodes. Those check it again, but can't say which network's it
		// is. Any name wg-quick takes passes: older versions recorded
		// such names, and the code that uses one says what to do about it.
		if n.Iface != "" && !wgconf.QuickIface(n.Iface) {
			return fmt.Errorf("network %s: iface isn't a name an interface can have (1 to 15 letters, digits and _ = + . -)", name)
		}
		if err := CheckSubnet(n.Subnet); n.Subnet.IsValid() && err != nil {
			return fmt.Errorf("network %s: subnet %w", name, err)
		}
		if err := CheckSubnet6(n.Subnet6); n.Subnet6.IsValid() && err != nil {
			return fmt.Errorf("network %s: subnet6 %w", name, err)
		}
		for _, mkey := range n.MemberNames() {
			m, member := n.Members[mkey], sanitize.Line(mkey)
			if m == nil {
				return fmt.Errorf("network %s, member %s: null instead of a member", name, member)
			}
			if err := CheckAddr(n.Subnet, m.IP); m.IP.IsValid() && err != nil {
				return fmt.Errorf("network %s, member %s: ip %w", name, member, err)
			}
			// wglink writes these keys into the member's peers' configs,
			// so a bad one would end up there; a key with a newline would
			// add lines of its own.
			if m.PubKey != "" && !wgconf.ValidKey(m.PubKey) {
				return fmt.Errorf("network %s, member %s: pubkey isn't a valid WireGuard public key", name, member)
			}
		}
	}
	return nil
}

// Prefix lengths a network's subnets can have. wglink.yaml takes IPv4
// subnets from /8 to /30 and IPv6 ones from /32 to /120, and an automatic
// IPv6 subnet is a /64. An automatic IPv4 subnet is the size
// defaults.prefix gives, which can be as short as defaults.pool. /31 and
// /32 leave no address for a member.
const (
	minBits4, maxBits4 = 1, 30
	minBits6, maxBits6 = 32, 120
)

// CheckSubnet reports what is wrong with p as a network's IPv4 subnet: it
// must be an IPv4 network address, with a prefix length from /1 to /30.
// The error reads after the subnet's name, as in "subnet " + err.
func CheckSubnet(p netip.Prefix) error {
	switch {
	case !p.IsValid():
		return errors.New("is missing")
	case !p.Addr().Is4():
		return fmt.Errorf("%s isn't IPv4", p)
	case p != p.Masked():
		return fmt.Errorf("%s has host bits set", p)
	case p.Bits() < minBits4 || p.Bits() > maxBits4:
		return fmt.Errorf("%s: prefix length must be between /%d and /%d", p, minBits4, maxBits4)
	}
	return nil
}

// CheckSubnet6 reports what is wrong with p as a network's IPv6 subnet: it
// must be an IPv6 network address, not an IPv4-mapped one, with a prefix
// length from /32 to /120, as wglink.yaml takes.
func CheckSubnet6(p netip.Prefix) error {
	switch {
	case !p.IsValid():
		return errors.New("is missing")
	case !p.Addr().Is6() || p.Addr().Is4In6():
		return fmt.Errorf("%s isn't IPv6", p)
	case p != p.Masked():
		return fmt.Errorf("%s has host bits set", p)
	case p.Bits() < minBits6 || p.Bits() > maxBits6:
		return fmt.Errorf("%s: prefix length must be between /%d and /%d", p, minBits6, maxBits6)
	}
	return nil
}

// CheckAddr reports what is wrong with ip as a member's address in a
// network whose IPv4 subnet is subnet, which CheckSubnet should accept: it
// must be an IPv4 address in subnet, other than its network and broadcast
// addresses. The error reads after "ip ", and never quotes a zone.
func CheckAddr(subnet netip.Prefix, ip netip.Addr) error {
	switch {
	case !ip.IsValid():
		return errors.New("is missing")
	case ip.Zone() != "":
		// Only IPv6 addresses have one, and it can be any text.
		return errors.New("has a zone")
	case !ip.Is4():
		return fmt.Errorf("%s isn't IPv4", ip)
	case !subnet.IsValid():
		return fmt.Errorf("%s is set, but the network has no subnet", ip)
	case !subnet.Contains(ip):
		return fmt.Errorf("%s is outside subnet %s", ip, subnet)
	case ip == subnet.Masked().Addr() || ip == lastAddr(subnet):
		return fmt.Errorf("%s is the network or broadcast address of %s", ip, subnet)
	}
	return nil
}

// DropStrayAddrs forgets each recorded member address that its network's
// IPv4 subnet can't hold: one outside the subnet, or the subnet's network
// or broadcast address. A subnet or prefix change leaves such addresses
// behind for the members an apply didn't reach, because it was limited with
// --node or stopped partway, and so do an export and a state rebuild run
// while wglink.yaml and the state file disagree on the subnet. The
// allocator never reuses one, so the next plan gives each of those members
// a new address in the subnet, as it did before Load checked addresses.
// Addresses that are wrong in any other way, and any address in a network
// whose subnet is missing or wrong, are left for Check to refuse.
//
// It returns one message per address dropped, in network and member order,
// naming the network, the member and the address; names go through
// sanitize.Line, as in Check.
func (st *State) DropStrayAddrs() []string {
	var dropped []string
	for _, key := range slices.Sorted(maps.Keys(st.Networks)) {
		n := st.Networks[key]
		if n == nil || CheckSubnet(n.Subnet) != nil {
			continue
		}
		for _, mkey := range n.MemberNames() {
			m := n.Members[mkey]
			if m == nil || !m.IP.Is4() {
				continue
			}
			if err := CheckAddr(n.Subnet, m.IP); err != nil {
				dropped = append(dropped, fmt.Sprintf("network %s, member %s: its recorded address %v, so wglink dropped it and gives the member a new one", sanitize.Line(key), sanitize.Line(mkey), err))
				m.IP = netip.Addr{}
			}
		}
	}
	return dropped
}

// lastAddr returns the highest address in an IPv4 prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= 1<<(32-p.Bits()) - 1
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// Save writes the state to dir atomically. It first drops the member
// addresses DropStrayAddrs drops, which an apply limited with --node or
// stopped partway leaves behind after a subnet change, and it never writes
// a state that Load would refuse.
func (st *State) Save(dir string) error {
	_, err := st.Write(dir)
	return err
}

// Write is Save, and also returns the content it wrote.
func (st *State) Write(dir string) ([]byte, error) {
	data, err := st.Encode()
	if err != nil {
		return nil, err
	}
	if err := atomicfile.Write(filepath.Join(dir, FileName), data, 0o644); err != nil {
		return nil, err
	}
	return data, nil
}

// Encode returns the state as Write would write it, after dropping the
// member addresses DropStrayAddrs drops. It fails for a state Load would
// refuse.
func (st *State) Encode() ([]byte, error) {
	st.DropStrayAddrs()
	if err := st.Check(); err != nil {
		return nil, fmt.Errorf("not saving %s: %w", FileName, err)
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Backup keeps data, the content of a state file about to be replaced,
// in a new file beside it whose name has the time in it, such as
// wglink.state.json.20261205T143012Z.bak, and returns that name. The copy
// gets perm, the mode of the file it copies, so that it is no easier to
// read. It never writes over a file: if the name is taken, as by a backup
// made in the same second, it adds a number.
func Backup(dir string, data []byte, perm fs.FileMode, now time.Time) (string, error) {
	stem := FileName + "." + now.UTC().Format("20060102T150405Z")
	for n := 1; n <= 1000; n++ {
		name := stem + ".bak"
		if n > 1 {
			name = fmt.Sprintf("%s.%d.bak", stem, n)
		}
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = f.Write(data)
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(f.Name())
			return "", err
		}
		return name, nil
	}
	return "", fmt.Errorf("too many backups named %s*.bak in %s", stem, dir)
}

// Net returns the named network, creating it if needed.
func (st *State) Net(name string) *Network {
	n := st.Networks[name]
	if n == nil {
		n = &Network{Members: map[string]*Member{}}
		st.Networks[name] = n
	}
	return n
}

// Member returns the named member, creating it if needed.
func (n *Network) Member(name string) *Member {
	m := n.Members[name]
	if m == nil {
		m = &Member{}
		n.Members[name] = m
	}
	return m
}

// Addrs returns the recorded member addresses.
func (n *Network) Addrs() map[string]netip.Addr {
	out := map[string]netip.Addr{}
	for name, m := range n.Members {
		if m.IP.IsValid() {
			out[name] = m.IP
		}
	}
	return out
}

// MemberNames returns member names in sorted order.
func (n *Network) MemberNames() []string {
	names := make([]string, 0, len(n.Members))
	for name := range n.Members {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// NodeName returns the member that owns pubkey in the network, if any.
func (n *Network) NodeName(pubkey string) (string, bool) {
	for name, m := range n.Members {
		if m.PubKey != "" && m.PubKey == pubkey {
			return name, true
		}
	}
	return "", false
}
