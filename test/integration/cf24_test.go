//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDamagedKeyFiles (CF-24) runs Stage 0.2 item 4 with the real wg.
//
// A node's preshared key file is damaged, and only that node is applied,
// so it keeps the key it has and its config is written again with it ("load
// the preshared key"). Applying both ends would give them a new key
// instead. write.sh refuses the file, naming it and showing nothing of it,
// and changes nothing; before, wg quoted the whole damaged key in its error
// and wglink printed it. "wglink rotate", which the error suggests,
// replaces the keys and the tunnel works again.
//
// Then lib.sh's keyless runs the real wg on configs it can't read, as
// write.sh does should a key file change after it was checked: wg's
// messages stay, the values it quotes don't.
//
// The lab's leak check covers every key that was on a node.
func TestDamagedKeyFiles(t *testing.T) {
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.wglink("connect", "alpha", "bravo", "--name", "psk", "--psk")
	l.wglink("apply", "--yes")
	addrs := l.addrs("psk")

	conf := l.nodeFile("alpha", "wg-psk.conf")
	psk := strings.TrimSpace(l.nodeFile("alpha", "wg-psk.psk.bravo"))
	// Stage 0.2's "trailing garbage": wg would quote the whole line, key and all.
	l.root("sh", "-c", `printf '%sTRAILING-GARBAGE\n' "$2" >"$1"`, "sh", filepath.Join(l.nodes["alpha"].wgDir, "wg-psk.psk.bravo"), psk)
	out, err := l.tryWglink("apply", "--yes", "--node", "alpha")
	if err == nil {
		t.Fatalf("apply took a damaged preshared key file:\n%s", out)
	}
	if !strings.Contains(out, "/etc/wireguard/wg-psk.psk.bravo doesn't hold a valid preshared key for bravo") ||
		strings.Contains(out, "TRAILING") || strings.Contains(out, psk[:16]) {
		t.Errorf("want the file named and nothing of it shown:\n%s", out)
	}
	if l.nodeFile("alpha", "wg-psk.conf") != conf {
		t.Error("alpha's config changed")
	}
	l.wglink("rotate", "psk", "alpha", "--yes")
	l.pingAll([]string{"alpha", "bravo"}, addrs)

	lib, err := os.ReadFile("../../internal/node/scripts/lib.sh")
	if err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(l.mustOn("alpha", "wg", "genkey"))
	for name, c := range map[string]struct{ conf, want string }{
		"damaged key":  {"[Interface]\nPrivateKey = " + key[:40] + "!!!=\n", "Key is not the correct length or format (wglink hid the value)"},
		"unknown line": {"[Interface]\nPrivateKey = " + key + "\nSECOND-LINE-OF-THE-FILE " + key + "\n", "Line unrecognized (wglink hid the line)"},
	} {
		t.Run(name, func(t *testing.T) {
			// Written by root, as wglink's files are: where AppArmor confines
			// wg, as on Ubuntu 26.04, root can't read another user's 0600 file.
			l.root("sh", "-c", `umask 077; printf '%s' "$2" >"$1"`, "sh", filepath.Join(l.nodes["alpha"].wgDir, ".cf24.conf"), c.conf)
			out, err := l.on("alpha", "sh", "-c", string(lib)+"\nkeyless wg syncconf wg-psk /etc/wireguard/.cf24.conf")
			if err == nil || !strings.Contains(out, c.want) || !strings.Contains(out, "Configuration parsing error") ||
				strings.Contains(out, key[:16]) || strings.Contains(out, "SECOND-LINE") {
				t.Errorf("keyless wg syncconf: %v\n%s", err, out)
			}
		})
	}
	l.root("rm", "-f", filepath.Join(l.nodes["alpha"].wgDir, ".cf24.conf"))
}
