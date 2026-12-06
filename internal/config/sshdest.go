package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// sshForm is said with every complaint about an ssh: value.
const sshForm = "write host, user@host, ssh://user@host:port or the name of a Host entry in ~/.ssh/config"

// checkSSHDest checks an ssh: value, the destination wglink hands ssh after
// "--": a host, an address or an alias from ~/.ssh/config, with a user and @
// before it, or ssh://[user@]host[:port]. It takes only what ssh takes for
// these and nothing a shell reads as more than a word. OpenSSH before 9.6
// expanded a user or host with shell metacharacters into a ProxyCommand or
// Match exec that uses %r, %u or %h, so the field could run commands, which
// only exec: is for. Anything else belongs in a Host entry of
// ~/.ssh/config, which an alias then names.
func checkSSHDest(s string) error {
	if err := checkSSHForm(s); err != nil {
		return fmt.Errorf("%w; %s", err, sshForm)
	}
	return nil
}

func checkSSHForm(s string) error {
	if strings.HasPrefix(s, "-") {
		return fmt.Errorf("%q must not start with -", s)
	}
	for _, c := range s {
		if c <= ' ' || c > '~' {
			return fmt.Errorf("%q contains spaces or unprintable characters", s)
		}
	}
	if rest, ok := strings.CutPrefix(s, "ssh://"); ok {
		return checkSSHURI(rest)
	}
	if strings.Contains(s, "://") {
		return fmt.Errorf("%q: only ssh:// takes a URI, in lower case", s)
	}
	host := s
	if at := strings.LastIndex(s, "@"); at >= 0 {
		// ssh reads the last @ as the host's, so a user may hold an @.
		if err := checkSSHUser(s[:at], false); err != nil {
			return err
		}
		host = s[at+1:]
	}
	return checkSSHHost(host)
}

// checkSSHURI checks what follows ssh:// in a destination: [user@]host[:port].
// The host is a name or an IPv4 address: OpenSSH 9.6 reads no IPv6 address
// there, in brackets or not.
func checkSSHURI(s string) error {
	hostport := s
	if at := strings.LastIndex(s, "@"); at >= 0 {
		if err := checkSSHUser(s[:at], true); err != nil {
			return err
		}
		hostport = s[at+1:]
	}
	host, port, hasPort := strings.Cut(hostport, ":")
	if err := checkSSHHost(host); err != nil {
		return err
	}
	if hasPort {
		n, err := strconv.Atoi(port)
		if err != nil || port[0] == '+' || port[0] == '-' || n < 1 || n > 65535 {
			return fmt.Errorf("the port %q must be a number from 1 to 65535", port)
		}
	}
	return nil
}

// checkSSHUser checks the user before the last @. Outside a URI it may hold
// @ itself, as in user@example.com@host, and +. A URI's user can hold
// neither: where its user ends would be unclear, and ssh URL-decodes it, so
// a + there is a blank, which a ProxyCommand's %r would hand on as two
// words (the % of an escape is refused with the other characters).
func checkSSHUser(user string, inURI bool) error {
	if user == "" {
		return errors.New("no user before the @")
	}
	for i, part := range strings.Split(user, "@") {
		switch {
		case part == "":
			return fmt.Errorf("no user name between the @ signs of %q", user)
		case i > 0 && inURI:
			return fmt.Errorf("the user %q in a URI must not hold an @", user)
		case strings.HasPrefix(part, "-"):
			return fmt.Errorf("the user %q must not start with -", user)
		}
		for _, c := range part {
			switch {
			case sshHostChar(c):
			case c == '+' && inURI:
				return fmt.Errorf("'+' isn't allowed in the user %q of a URI, as ssh reads it as a space there: letters, digits and . _ - only", user)
			case c != '+':
				return fmt.Errorf("%q isn't allowed in the user %q: letters, digits and . _ + - only", c, user)
			}
		}
	}
	return nil
}

// checkSSHHost checks a host name, an alias or an address, which in the
// plain form may be an IPv6 address.
func checkSSHHost(host string) error {
	if host == "" {
		return errors.New("no host")
	}
	if strings.HasPrefix(host, "-") {
		return fmt.Errorf("the host %q must not start with -", host)
	}
	if !strings.Contains(host, ":") {
		return checkSSHName(host, "host", host)
	}
	// A colon: an IPv6 address, with the zone of a link-local one after a %.
	addr, zone, hasZone := strings.Cut(host, "%")
	if a, err := netip.ParseAddr(addr); err != nil || !a.Is6() {
		if err := checkSSHName(strings.ReplaceAll(addr, ":", ""), "host", host); err != nil {
			return err
		}
		return fmt.Errorf("%q isn't an IPv6 address, and ssh takes a port only in a URI", host)
	}
	if hasZone {
		if zone == "" {
			return fmt.Errorf("the zone after %% in %q is empty", host)
		}
		return checkSSHName(zone, "zone", host)
	}
	return nil
}

// checkSSHName checks that s, a part of whole, has only letters, digits and
// . _ - in it, as a host name, an alias and an IPv6 zone do.
func checkSSHName(s, what, whole string) error {
	for _, c := range s {
		if !sshHostChar(c) {
			return fmt.Errorf("%q isn't allowed in the %s %q: letters, digits and . _ - only", c, what, whole)
		}
	}
	return nil
}

// sshHostChar reports whether c can be in a host name or alias: letters,
// digits and . _ - only.
func sshHostChar(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
}
