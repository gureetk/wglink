package wgconf

import (
	"strings"
	"testing"
)

// TestNameEdges states what each name rule in names.go takes at its edges,
// as its pattern draws them (the Stage 6 sign-off's suggestion 7):
//
//   - ValidNodeName: 1 to 32 characters, lowercase letters, digits and
//     "-", starting with a lowercase letter; a trailing or doubled "-" is
//     taken.
//   - ValidIface: 1 to 15 letters of either case, digits, "-" and "_",
//     starting with a letter or digit, and not all, default or interfaces.
//   - QuickIface: wg-quick's own, 1 to 15 letters, digits and "_=+.-",
//     anywhere.
//
// Nothing outside ASCII and no control character is taken by any of
// them, and none matches across a newline. A pattern loosened at one of
// these edges, such as a node name of 33 characters or one starting with
// a digit or "-", fails here; before, no test noticed (the sign-off's
// M81-3 to M81-5).
func TestNameEdges(t *testing.T) {
	n := strings.Repeat
	for _, tc := range []struct {
		s                  string
		node, iface, quick bool
	}{
		{"", false, false, false},
		{"a", true, true, true},
		{"z9", true, true, true},
		{n("a", 15), true, true, true},
		{n("a", 16), true, false, false},
		{n("a", 32), true, false, false},
		{n("a", 33), false, false, false},
		{"a" + n("-", 31), true, false, false},
		// The first character.
		{"-a", false, false, true},
		{"_a", false, false, true},
		{"1a", false, true, true},
		{"0", false, true, true},
		{"Ab", false, true, true},
		{"A", false, true, true},
		{".a", false, false, true},
		{"=a", false, false, true},
		// The others.
		{"aB", false, true, true},
		{"a-", true, true, true},
		{"a--b", true, true, true},
		{"a_b", false, true, true},
		{"a.b", false, false, true},
		{"a+b", false, false, true},
		{"a=b", false, false, true},
		{".", false, false, true},
		{"..", false, false, true},
		{"a/b", false, false, false},
		{"a:b", false, false, false},
		{"a@b", false, false, false},
		// Reserved for interfaces alone, and matched exactly.
		{"all", true, false, true},
		{"default", true, false, true},
		{"interfaces", true, false, true},
		{"ALL", false, true, true},
		{"all0", true, true, true},
		// Outside ASCII.
		{"é", false, false, false},
		{"aé", false, false, false},
		{"\uff41", false, false, false},  // a fullwidth a
		{"a\u200b", false, false, false}, // a zero-width space
		{"a\u0661", false, false, false}, // an Arabic-Indic one
		// Control characters and white space, a newline at either end too.
		{"a\n", false, false, false},
		{"\na", false, false, false},
		{"a\nb", false, false, false},
		{"a\r", false, false, false},
		{"a\x00", false, false, false},
		{"a\x00b", false, false, false},
		{"a\tb", false, false, false},
		{"a b", false, false, false},
		{" a", false, false, false},
		{"a\x1b", false, false, false},
		{"a\x7f", false, false, false},
		{"a\x9b", false, false, false},
	} {
		if got := ValidNodeName(tc.s); got != tc.node {
			t.Errorf("ValidNodeName(%q) = %v, want %v", tc.s, got, tc.node)
		}
		if got := ValidIface(tc.s); got != tc.iface {
			t.Errorf("ValidIface(%q) = %v, want %v", tc.s, got, tc.iface)
		}
		if got := QuickIface(tc.s); got != tc.quick {
			t.Errorf("QuickIface(%q) = %v, want %v", tc.s, got, tc.quick)
		}
	}
}
