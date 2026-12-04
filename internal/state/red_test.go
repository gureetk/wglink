package state

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gureetk/wglink/internal/knownfail"
	"github.com/gureetk/wglink/internal/wgconf"
)

// Red tests for CF-01 (keys in the state file are taken verbatim) and CF-09
// (state values are type-checked but not sanity-checked). Each runs under
// knownfail until Stage 1 validates the state file on load.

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

// TestLoadRejectsBadKeys: anyone who can change wglink.state.json can store
// any string as a member's key, and plan renders it into the member's
// peers' configs. A key with a newline becomes extra config lines there.
func TestLoadRejectsBadKeys(t *testing.T) {
	if st, err := loadJSON(t, lab(`"`+goodKey+`"`)); err != nil || st.Networks["lab"].Members["pve1"].PubKey != goodKey {
		t.Fatalf("a good key: %v", err)
	}
	for name, key := range map[string]string{
		"not a key":     `"not-a-key"`,
		"multi-line":    `"` + goodKey + `\n\n[Interface]\nPostUp = touch /tmp/wglink-cf01"`,
		"trailing CR":   `"` + goodKey + `\r"`,
		"43 characters": `"` + goodKey[:43] + `"`,
	} {
		t.Run(name, func(t *testing.T) {
			knownfail.Run(t, "CF-01", 1, knownfail.Message("Load kept pubkey"), func(t testing.TB) {
				st, err := loadJSON(t, lab(key))
				if err != nil {
					return
				}
				if got := st.Networks["lab"].Members["pve1"].PubKey; got != "" && !wgconf.ValidKey(got) {
					t.Errorf("Load kept pubkey %q", got)
				}
			})
		})
	}
}

// TestLoadRejectsBadValues: a null entry becomes a nil pointer that Load,
// Addrs and NodeName dereference, and an IPv6 subnet in the IPv4 field
// makes the allocator panic later.
func TestLoadRejectsBadValues(t *testing.T) {
	for _, c := range []struct{ name, networks string }{
		{"null network", `"lab": null`},
		{"null member", `"lab": {"subnet": "10.99.0.0/24", "members": {"pve1": null}}`},
		{"IPv6 subnet in the IPv4 field", `"lab": {"subnet": "fd00:1:2::/64", "members": {"pve1": {"ip": "fd00:1:2::1"}}}`},
		{"IPv4 subnet in the IPv6 field", `"lab": {"subnet": "10.99.0.0/24", "subnet6": "10.98.0.0/24", "members": {"pve1": {"ip": "10.99.0.1"}}}`},
		{"member outside the subnet", `"lab": {"subnet": "10.99.0.0/24", "members": {"pve1": {"ip": "10.98.0.1"}}}`},
		{"member address with a zone", `"lab": {"subnet": "10.99.0.0/24", "subnet6": "fd00:1:2::/64", "members": {"pve1": {"ip": "fe80::1%eth0"}}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			// Today Load accepts each one, and a null entry then panics
			// in Addrs or NodeName.
			want := knownfail.Message("Load accepted").OrPanic("invalid memory address or nil pointer dereference")
			knownfail.Run(t, "CF-09", 1, want, func(t testing.TB) {
				st, err := loadJSON(t, c.networks)
				if err == nil {
					t.Errorf("Load accepted %s", c.networks)
					// What later code does with it.
					for _, n := range st.Networks {
						n.Addrs()
						n.NodeName(goodKey)
					}
				}
			})
		})
	}
	// Control: a sane network loads.
	if _, err := loadJSON(t, lab(`"`+goodKey+`"`)); err != nil {
		t.Errorf("a sane network: %v", err)
	}
}
