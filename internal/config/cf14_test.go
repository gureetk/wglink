package config

import (
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/knownfail"
)

// TestInterfaceNamesD1 checks inventory validation against decision D1:
// names wglink creates are 1 to 15 characters, letters, digits, "-" and
// "_", starting with a letter or digit, and not "all", "default" or
// "interfaces"; the error names the network and the rule. Names today's
// wider pattern accepts are red tests for CF-14 (Stage 1).
func TestInterfaceNamesD1(t *testing.T) {
	parse := func(iface string) error {
		_, err := Parse("wglink.yaml", []byte("version: 1\nnetworks:\n  lab: {iface: '"+iface+"'}\n"))
		return err
	}
	refused := func(t testing.TB, iface string) {
		t.Helper()
		err := parse(iface)
		if err == nil {
			t.Errorf("iface %q was accepted", iface)
		} else if !strings.Contains(err.Error(), "network lab") || !strings.Contains(err.Error(), "iface") {
			t.Errorf("iface %q: the error doesn't name the network and the setting: %v", iface, err)
		}
	}
	for _, iface := range []string{"wg0", "wg-lab", "a", "x_y", "0wg", "WG0", "wg_9-b", strings.Repeat("a", 15)} {
		if err := parse(iface); err != nil {
			t.Errorf("iface %q: %v", iface, err)
		}
	}
	// Refused today, and by D1.
	for _, iface := range []string{strings.Repeat("a", 16), "a b", "a/b", "a:b", "wgé", "a\tb"} {
		refused(t, iface)
	}
	// Accepted today; D1 refuses them.
	for _, iface := range []string{"-x", "_x", ".", "..", "a.b", "wg0.psk", "wg9.service", "a+b", "a=b", "all", "default", "interfaces"} {
		t.Run(iface, func(t *testing.T) {
			knownfail.Run(t, "CF-14", 1, knownfail.Message("was accepted"), func(t testing.TB) { refused(t, iface) })
		})
	}
}
