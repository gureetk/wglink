package config

import (
	"strings"
	"testing"
)

// TestNetworkNameEdges states what ValidNetworkName takes at its edges,
// as netNameRE draws them: 1 to 12 lowercase letters, digits and "-",
// starting with a lowercase letter. With "wg-" before it the default
// interface name stays within the 15 characters an interface name has.
// Before, only a name of 13 characters was tried.
func TestNetworkNameEdges(t *testing.T) {
	for _, tc := range []struct {
		s  string
		ok bool
	}{
		{"", false},
		{"a", true},
		{"lab", true},
		{strings.Repeat("a", 12), true},
		{strings.Repeat("a", 13), false},
		{"a-", true},
		{"a--b", true},
		{"a9", true},
		{"-a", false},
		{"1a", false},
		{"_a", false},
		{"Ab", false},
		{"aB", false},
		{"a_b", false},
		{"a.b", false},
		{"a/b", false},
		{"é", false},
		{"aé", false},
		{"a\n", false},
		{"\na", false},
		{"a\x00", false},
		{"a b", false},
		{"a\x1b", false},
	} {
		if got := ValidNetworkName(tc.s); got != tc.ok {
			t.Errorf("ValidNetworkName(%q) = %v, want %v", tc.s, got, tc.ok)
		}
		// The default interface name of every network name taken is one
		// wglink may create.
		if tc.ok && len("wg-"+tc.s) > 15 {
			t.Errorf("wg-%s is longer than an interface name may be", tc.s)
		}
	}
}
