package config

import (
	"strconv"
	"strings"
	"testing"
)

// CF-26: the ssh: field takes what ssh takes for a user, a host and an alias,
// and nothing else. ssh -- DEST keeps a value from being read as an option,
// but OpenSSH before 9.6 handed a user or host with shell metacharacters to
// a ProxyCommand or Match exec that expands %r, %u or %h, which is local
// command execution from a field other than exec:.

// TestSSHDestinations is the table of what ssh: takes. An empty want means
// the value loads; otherwise the error must contain it.
func TestSSHDestinations(t *testing.T) {
	const form = "write host, user@host, ssh://user@host:port or the name of a Host entry in ~/.ssh/config"
	for _, tc := range []struct{ name, dest, want string }{
		// What the README and the commands' help show, and what people write.
		{"alias", "pi-garage", ""},
		{"short alias", "a", ""},
		{"alias with a dot and underscore", "Pi_garage.lan", ""},
		{"user and host", "admin@nas.lan", ""},
		{"user and address", "root@192.168.1.10", ""},
		{"user with dots and plus", "john.doe+wg@host", ""},
		{"user from a directory", "john.doe@example.com@host", ""},
		{"user with an underscore", "svc_backup@web-101.lan", ""},
		{"IPv6 address", "root@2001:db8::1", ""},
		{"IPv6 address alone", "fd00::1", ""},
		{"IPv6 link-local with a zone", "root@fe80::1%eth0", ""},
		{"URI", "ssh://root@192.168.1.10", ""},
		{"URI with a port", "ssh://root@nas.lan:2222", ""},
		{"URI without a user", "ssh://nas.lan:22", ""},
		{"URI with an IPv4 address and a port", "ssh://root@192.168.1.10:2222", ""},

		// A value that starts with - is never a destination.
		{"option", "-oProxyCommand=x", "must not start with -"},
		{"dash", "-", "must not start with -"},
		{"URI option", "ssh://-oProxyCommand=x@host", "user"},
		{"user after a dash", "user@-oProxyCommand=x", "host"},
		{"URI host dash", "ssh://-x", "host"},
		{"URI user dash", "ssh://-x@host", "the user"},
		{"second user part dash", "a@-b@host", "the user"},

		// Shell metacharacters in a user, a host or an alias.
		{"semicolon in a host", "root@host;id", "';'"},
		{"command substitution", "root@$(id)", "'$'"},
		{"backticks in a user", "`id`@host", "'`'"},
		{"backticks in a host", "root@`id`", "'`'"},
		{"pipe", "root@host|id", "'|'"},
		{"ampersand", "root@host&id", "'&'"},
		{"redirect", "root@host>x", "'>'"},
		{"single quote", "root@ho'st", `'\''`},
		{"double quote", `root@ho"st`, `'"'`},
		{"backslash", `DOM\user@host`, `'\\'`},
		{"glob", "root@h*", "'*'"},
		{"question mark", "root@h?", "'?'"},
		{"brace", "root@{a,b}", "'{'"},
		{"hash", "root@host#x", "'#'"},
		{"tilde", "~root@host", "'~'"},
		{"percent token in a host", "root@%h", "'%'"},
		{"percent token in a user", "%r@host", "'%'"},
		{"equals", "a=b", "'='"},
		{"exclamation mark", "root@host!", "'!'"},
		{"comma", "a,b", "','"},
		{"slash", "root@host/x", "'/'"},
		{"URI with a path", "ssh://root@host/x", "'/'"},
		{"URI with a query", "ssh://root@host?x=1", "'?'"},
		{"URI percent escape", "ssh://root%40x@host", "'%'"},
		{"URI with two ats", "ssh://a@b@host", "user"},

		// + is a user's only, and not in a URI: ssh URL-decodes a URI's
		// user, so a + there is a blank, and ssh://a+b@host reaches a
		// ProxyCommand's %r as the two words a and b. Before 9.6 nothing
		// stopped ssh://a+-Fevil@host handing -Fevil to the ssh -l %r of
		// a jump host's ProxyCommand.
		{"plus in a URI's user", "ssh://a+b@host", "ssh reads it as a space"},
		{"plus and an option in a URI's user", "ssh://a+-Fevil@host", "ssh reads it as a space"},
		{"plus alone as a URI's user", "ssh://+@host:22", "ssh reads it as a space"},
		{"plus in a host", "root@a+b", "'+' isn't allowed in the host"},
		{"plus in an alias", "alias+1", "'+' isn't allowed in the host"},
		{"plus in a URI's host", "ssh://root@a+b:22", "'+' isn't allowed in the host"},
		{"plus in an IPv6 zone", "fe80::1%e+h0", "'+' isn't allowed in the zone"},

		// Blanks, control characters and bytes that aren't ASCII.
		{"space", "a b", "spaces or unprintable"},
		{"leading space", " host", "spaces or unprintable"},
		{"tab", "root@host\tid", "spaces or unprintable"},
		{"newline", "root@host\nid", "spaces or unprintable"},
		{"NUL", "root@host\x00id", "spaces or unprintable"},
		{"DEL", "root@host\x7f", "spaces or unprintable"},
		{"not ASCII", "root@héllo", "spaces or unprintable"},

		// Shapes ssh can't read.
		{"no host", "root@", "no host"},
		{"no user", "@host", "no user"},
		{"empty user part", "a@@host", "no user"},
		{"URI without a host", "ssh://", "no host"},
		{"URI without a host after the user", "ssh://root@", "no host"},
		{"URI with an empty user", "ssh://@host", "no user"},
		{"port in the plain form", "root@nas.lan:22", "takes a port only in a URI"},
		{"host and port", "nas.lan:22", "takes a port only in a URI"},
		{"brackets in the plain form", "root@[::1]", "'['"},
		{"URI port zero", "ssh://nas.lan:0", "port"},
		{"URI port too big", "ssh://nas.lan:65536", "port"},
		{"URI port not a number", "ssh://nas.lan:ssh", "port"},
		{"URI port empty", "ssh://nas.lan:", "port"},
		{"URI IPv6 without brackets", "ssh://::1", "no host"},
		{"URI IPv6 in brackets", "ssh://root@[2001:db8::1]:2222", "'['"},
		{"URI IPv6 in brackets, alone", "ssh://[::1]", "'['"},
		{"URI port with a sign", "ssh://nas.lan:+22", "port"},
		{"URI scheme in capitals", "SSH://host", "only ssh:// takes a URI"},
		{"another scheme", "http://host", "only ssh:// takes a URI"},
		{"IPv6 zone with odd characters", "fe80::1%e;h0", "';'"},
		{"IPv6 zone empty", "fe80::1%", "zone"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse("x", []byte("version: 1\nnodes:\n  a: {ssh: "+strconv.Quote(tc.dest)+"}\n"))
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("ssh: %q: %v", tc.dest, err)
			case tc.want != "" && err == nil:
				t.Errorf("ssh: %q loaded; want an error with %q", tc.dest, tc.want)
			case tc.want != "" && !strings.Contains(err.Error(), tc.want):
				t.Errorf("ssh: %q: %v\nwant it to contain %q", tc.dest, err, tc.want)
			case tc.want != "" && !strings.Contains(err.Error(), "node a: ssh: "):
				t.Errorf("ssh: %q: %v\nwant it to name the node and the field", tc.dest, err)
			}
			if err != nil && !strings.Contains(err.Error(), form) {
				t.Errorf("ssh: %q: %v\nwant it to say how to write one: %s", tc.dest, err, form)
			}
		})
	}
}
