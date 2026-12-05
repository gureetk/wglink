package state

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Tests for CF-01 (keys in the state file must be valid keys) and CF-09
// (state values must be sane, not only of the right type).

// goodKey is a real, canonically encoded public key.
const goodKey = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="

// loadJSON writes a state file holding networks and loads it.
func loadJSON(t testing.TB, networks string) (*State, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(`{"version": 1, "networks": {`+networks+`}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	return Load(dir)
}

// lab is a network whose member pve1 has the given JSON pubkey.
func lab(pubkey string) string {
	return `"lab": {"iface": "wg-lab", "subnet": "10.99.0.0/24", "port": 51820, "members": {
		"pve1": {"ip": "10.99.0.1", "pubkey": ` + pubkey + `},
		"nas": {"ip": "10.99.0.2", "pubkey": "q3F4sTqKG6c4kBxD7l6ZXpXwFfXoXJpPq2mWm3c1yE0="}}}`
}

// TestLoadRejectsBadKeys: anyone who can change wglink.state.json could
// store any string as a member's key, and plan would render it into the
// member's peers' configs; a key with a newline would become extra config
// lines there. Load must refuse it, naming the network and the member.
//
// The check looks for the stored value itself, not at what
// wgconf.ValidKey thinks of it, so that it doesn't depend on the function
// it tests. The non-canonical key is one Go's lax base64 decoding takes and
// wg refuses.
func TestLoadRejectsBadKeys(t *testing.T) {
	if st, err := loadJSON(t, lab(`"`+goodKey+`"`)); err != nil || st.Networks["lab"].Members["pve1"].PubKey != goodKey {
		t.Fatalf("a good key: %v", err)
	}
	for _, c := range []struct {
		name string
		json string // as stored
		key  string // as Go reads it
	}{
		{"not a key", `"not-a-key"`, "not-a-key"},
		{"multi-line", `"` + goodKey + `\n\n[Interface]\nPostUp = touch /tmp/wglink-cf01"`, goodKey + "\n\n[Interface]\nPostUp = touch /tmp/wglink-cf01"},
		{"trailing CR", `"` + goodKey + `\r"`, goodKey + "\r"},
		{"43 characters", `"` + goodKey[:43] + `"`, goodKey[:43]},
		// goodKey with the last character's unused bits set: Go's lax
		// base64 decoder gives the same 32 bytes, wg refuses it.
		{"non-canonical", `"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBml="`, "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBml="},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, err := loadJSON(t, lab(c.json))
			if err == nil {
				// Any part of the stored value: its first line, trimmed,
				// up to 40 characters, which no other key here has.
				trace, _, _ := strings.Cut(c.key, "\n")
				trace = strings.TrimSpace(trace)
				trace = trace[:min(len(trace), 40)]
				if got := st.Networks["lab"].Members["pve1"].PubKey; strings.Contains(got, trace) {
					t.Errorf("Load kept pubkey %q", got)
				}
				t.Fatal("Load took the file")
			}
			if msg := err.Error(); !strings.Contains(msg, "network lab, member pve1") || strings.Contains(msg, "PostUp") {
				t.Errorf("Load's error should name the network and member, and not quote the value: %v", err)
			}
		})
	}
}

// TestLoadRejectsBadValues: a null entry becomes a nil pointer that Load,
// Addrs and NodeName dereference, and an IPv6 subnet in the IPv4 field
// makes the allocator panic later. Load must refuse each value wglink
// never records, naming the network (and member) and how to recover.
//
// A member address the subnet can't hold (outside it, or its network or
// broadcast address) was refused here too until the Stage 1 sign-off; such
// an address is now dropped with a warning, see TestLoadDropsStrayAddrs.
//
// The zone cases can't be isolated from "not IPv4": state has only an IPv4
// "ip" field, and only IPv6 addresses take a zone. They are told apart by
// the message, which must not quote the zone, as it can be any text.
func TestLoadRejectsBadValues(t *testing.T) {
	for _, c := range []struct{ name, networks, where string }{
		{"null network", `"lab": null`, "network lab:"},
		{"null member", `"lab": {"subnet": "10.99.0.0/24", "members": {"pve1": null}}`, "network lab, member pve1:"},
		{"IPv6 subnet in the IPv4 field", `"lab": {"subnet": "fd00:1:2::/64", "members": {"pve1": {"ip": "fd00:1:2::1"}}}`, "network lab:"},
		{"IPv4-mapped subnet in the IPv4 field", `"lab": {"subnet": "::ffff:10.99.0.0/120", "members": {}}`, "network lab:"},
		{"short IPv6 subnet in the IPv4 field", `"lab": {"subnet": "fd00::/24", "members": {}}`, "network lab: subnet fd00::/24 isn't IPv4"},
		{"IPv4 subnet in the IPv6 field", `"lab": {"subnet": "10.99.0.0/24", "subnet6": "10.98.0.0/24", "members": {"pve1": {"ip": "10.99.0.1"}}}`, "network lab:"},
		{"IPv4-mapped subnet in the IPv6 field", `"lab": {"subnet": "10.99.0.0/24", "subnet6": "::ffff:10.98.0.0/120", "members": {}}`, "network lab:"},
		{"subnet with host bits", `"lab": {"subnet": "10.99.0.5/24", "members": {"pve1": {"ip": "10.99.0.6"}}}`, "network lab:"},
		{"IPv6 subnet with host bits", `"lab": {"subnet": "10.99.0.0/24", "subnet6": "fd00:1:2::1/64", "members": {}}`, "network lab:"},
		{"31-bit subnet", `"lab": {"subnet": "10.99.0.0/31", "members": {}}`, "network lab:"},
		{"32-bit subnet", `"lab": {"subnet": "10.99.0.1/32", "members": {"pve1": {"ip": "10.99.0.1"}}}`, "network lab:"},
		{"0-bit subnet", `"lab": {"subnet": "0.0.0.0/0", "members": {}}`, "network lab:"},
		{"124-bit IPv6 subnet", `"lab": {"subnet": "10.99.0.0/24", "subnet6": "fd00:1:2::/124", "members": {}}`, "network lab:"},
		{"16-bit IPv6 subnet", `"lab": {"subnet": "10.99.0.0/24", "subnet6": "fd00::/16", "members": {}}`, "network lab:"},
		{"member address without a subnet", `"lab": {"members": {"pve1": {"ip": "10.99.0.1"}}}`, "network lab, member pve1:"},
		{"IPv4-mapped member address", `"lab": {"subnet": "10.99.0.0/24", "members": {"pve1": {"ip": "::ffff:10.99.0.1"}}}`, "network lab, member pve1: ip ::ffff:10.99.0.1 isn't IPv4"},
		{"member address with a zone", `"lab": {"subnet": "10.99.0.0/24", "subnet6": "fd00:1:2::/64", "members": {"pve1": {"ip": "fe80::1%eth0"}}}`, "network lab, member pve1: ip has a zone"},
		{"member address with a hostile zone", `"lab": {"subnet": "10.99.0.0/24", "members": {"pve1": {"ip": "fe80::1%\u001b]0;owned\u0007"}}}`, "network lab, member pve1: ip has a zone"},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, err := loadJSON(t, c.networks)
			if err == nil {
				t.Errorf("Load accepted %s", c.networks)
				// What later code does with it.
				for _, n := range st.Networks {
					n.Addrs()
					n.NodeName(goodKey)
				}
				return
			}
			msg := err.Error()
			if !strings.Contains(msg, c.where) || !strings.Contains(msg, `run "wglink state rebuild"`) {
				t.Errorf("Load's error should name %q and say how to recover: %v", c.where, err)
			}
			if strings.Contains(msg, "eth0") || strings.Contains(msg, "owned") {
				t.Errorf("Load's error quotes a zone: %q", msg)
			}
		})
	}
	// Controls: sane networks load, including the edges of what wglink
	// can record, a network without a subnet yet, and a member without an
	// address yet (apply records a new member's key before its address).
	for _, networks := range []string{
		lab(`"` + goodKey + `"`),
		`"lab": {"subnet": "10.99.0.0/30", "subnet6": "fd00:1:2::/120", "members": {"pve1": {"ip": "10.99.0.1"}, "nas": {"ip": "10.99.0.2"}}}`,
		`"lab": {"subnet": "10.0.0.0/8", "subnet6": "fd00::/32", "members": {"pve1": {"ip": "10.255.255.254"}}}`,
		`"lab": {"subnet": "0.0.0.0/1", "members": {}}`,
		`"lab": {"members": {"pve1": {"pubkey": "` + goodKey + `"}}}`,
		`"lab": {"subnet": "10.99.0.0/24", "members": null}`,
	} {
		if _, err := loadJSON(t, networks); err != nil {
			t.Errorf("a sane network: %v\n%s", err, networks)
		}
	}
}

// TestLoadDropsStrayAddrs: these three rows were in TestLoadRejectsBadValues
// in Stage 0, which required Load to refuse them. wglink writes such an
// address itself: a subnet or prefix change applied with --node, or by an
// apply that stopped partway, recorded the new subnet while members it
// didn't reach kept their old addresses, and the allocator ignored those
// addresses. Refusing them locked the user out of every command. Since the
// Stage 1 sign-off (required change 1, the owner's decision B), Load drops
// such an address, says so naming the network, the member and the address,
// and the next plan gives the member a new one. Save drops them too, so
// wglink no longer writes them. Anything else wrong with an address, or with
// the subnet, still fails Load (TestLoadRejectsBadValues).
func TestLoadDropsStrayAddrs(t *testing.T) {
	for _, c := range []struct{ name, ip, why string }{
		{"member outside the subnet", "10.98.0.1", "10.98.0.1 is outside subnet 10.99.0.0/24"},
		{"member at the network address", "10.99.0.0", "10.99.0.0 is the network or broadcast address of 10.99.0.0/24"},
		{"member at the broadcast address", "10.99.0.255", "10.99.0.255 is the network or broadcast address of 10.99.0.0/24"},
	} {
		t.Run(c.name, func(t *testing.T) {
			networks := `"lab": {"subnet": "10.99.0.0/24", "members": {"pve1": {"ip": "` + c.ip + `", "pubkey": "` + goodKey + `"}, "nas": {"ip": "10.99.0.2"}}}`
			st, err := loadJSON(t, networks)
			if err != nil {
				t.Fatalf("Load refused: %v", err)
			}
			lab := st.Networks["lab"]
			if pve1 := lab.Members["pve1"]; pve1 == nil || pve1.IP.IsValid() || pve1.PubKey != goodKey {
				t.Errorf("pve1 should keep its key and lose its address: %+v", pve1)
			}
			if nas := lab.Members["nas"]; nas == nil || nas.IP.String() != "10.99.0.2" {
				t.Errorf("nas should keep its address: %+v", nas)
			}
			if len(st.Dropped) != 1 || !strings.Contains(st.Dropped[0], "network lab, member pve1: its recorded address "+c.why) {
				t.Errorf("Dropped should name the network, the member and the address: %q", st.Dropped)
			}
		})
	}
}
