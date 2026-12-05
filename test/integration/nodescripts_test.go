//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// failsScript makes a node fail each script that has a line starting with
// marker ("WG_PSKS=" is psk.sh's, "WG_CONFIG=" write.sh's), as a node where
// that script fails would; other scripts run as before. It lasts until the
// returned func is called.
func (l *lab) failsScript(name, marker string) (back func()) {
	l.t.Helper()
	wrapper := l.nodes[name].run[0]
	plain, err := os.ReadFile(wrapper)
	if err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(wrapper+".plain", plain, 0o755); err != nil {
		l.t.Fatal(err)
	}
	put := func(text []byte) {
		// A new file renamed into place: a shell may be reading the old one.
		if err := os.WriteFile(wrapper+".new", text, 0o755); err != nil {
			l.t.Fatal(err)
		}
		if err := os.Rename(wrapper+".new", wrapper); err != nil {
			l.t.Fatal(err)
		}
	}
	put([]byte(`#!/bin/sh
t=$(mktemp) || exit 1
cat >"$t"
if grep -q '^` + marker + `' "$t"; then rm -f "$t"; echo "test: this script fails on this node" >&2; exit 1; fi
"$0.plain" "$@" <"$t"
s=$?
rm -f "$t"
exit $s
`))
	return func() { put(plain) }
}

// pskAgree reports whether a and b run the same preshared key for each
// other in iface, and whether that is none, without showing it.
func (l *lab) pskAgree(t *testing.T, iface, a, b string) (agree, none bool) {
	t.Helper()
	pub := func(n string) string { return strings.TrimSpace(l.mustOn(n, "wg", "show", iface, "public-key")) }
	psk := func(n, peer string) string {
		for _, line := range strings.Split(l.mustOn(n, "wg", "show", iface, "preshared-keys"), "\n") {
			if f := strings.Fields(line); len(f) == 2 && f[0] == peer {
				return f[1]
			}
		}
		t.Errorf("%s's %s has no peer %s", n, iface, peer)
		return "?"
	}
	ka, kb := psk(a, pub(b)), psk(b, pub(a))
	return ka == kb, ka == "(none)"
}

// setNodeFile writes a file in a node's WireGuard directory, mode 0600, as
// root.
func (l *lab) setNodeFile(node, file, text string) {
	l.t.Helper()
	l.root("sh", "-c", `umask 077; printf '%s' "$2" >"$1"`, "sh", filepath.Join(l.nodes[node].wgDir, file), text)
}
