package wgconf

import "regexp"

// ifaceRE is the pattern for names wglink gives interfaces: what every
// tool, file name and systemd unit it puts the name in can take. wg-quick
// allows more ("=", "+", "." and a leading "-" or "_"), but "=" and "+"
// aren't valid in systemd unit names, a dot collides with wglink's own file
// suffixes and with unit types, and a leading "-" reads as an option.
var ifaceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,14}$`)

// IfaceRule says which names ValidIface takes, for error messages.
const IfaceRule = "1-15 letters, digits, - or _, starting with a letter or digit, and not all, default or interfaces"

// ValidIface reports whether wglink may create an interface named s.
func ValidIface(s string) bool { return ifaceRE.MatchString(s) && !ReservedIface(s) }

// ReservedIface reports whether s is a name wg show reads as a keyword
// ("all", "interfaces") or that Linux keeps for its sysctl directories
// ("all", "default"). wglink never creates one, and never asks wg show
// about one. The match is exact: wg and Linux compare names byte for byte.
func ReservedIface(s string) bool {
	switch s {
	case "all", "default", "interfaces":
		return true
	}
	return false
}
