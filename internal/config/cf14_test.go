package config

import (
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/wgconf"
)

// TestInterfaceNamesD1 checks inventory validation against decision D1:
// names wglink creates are 1 to 15 characters, letters, digits, "-" and
// "_", starting with a letter or digit, and not "all", "default" or
// "interfaces"; the error names the network, the setting and the rule
// (CF-14).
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
		} else if msg := err.Error(); !strings.Contains(msg, "network lab: iface:") || !strings.Contains(msg, wgconf.IfaceRule) {
			t.Errorf("iface %q: the error doesn't name the network, the setting and the rule: %v", iface, err)
		}
	}
	// The reserved names are matched exactly, as wg and Linux match them.
	for _, iface := range []string{"wg0", "wg-lab", "a", "x_y", "0wg", "WG0", "wg_9-b", strings.Repeat("a", 15), "ALL", "all0", "defaults", "Interfaces", "a-", "a_"} {
		if err := parse(iface); err != nil {
			t.Errorf("iface %q: %v", iface, err)
		}
	}
	// The default, wg-NAME, is always allowed: network names are at most 12
	// lowercase letters, digits and hyphens.
	if _, err := Parse("wglink.yaml", []byte("version: 1\nnetworks:\n  abcdefghij-1: {}\n")); err != nil {
		t.Errorf("default iface: %v", err)
	}
	for _, iface := range []string{strings.Repeat("a", 16), "a b", "a/b", "a:b", "wgé", "a\tb"} {
		refused(t, iface)
	}
	// Names wg-quick's pattern accepts, which wglink took before D1.
	for _, iface := range []string{"-x", "_x", ".", "..", "a.b", "wg0.psk", "wg9.service", "a+b", "a=b", "all", "default", "interfaces"} {
		t.Run(iface, func(t *testing.T) { refused(t, iface) })
	}
}
