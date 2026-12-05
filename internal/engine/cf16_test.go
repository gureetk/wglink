package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRotateLeavesNoCopyOfTheOldKeys: after "apply --rotate" no file on
// any node holds the private key or the preshared keys that were replaced
// (CF-16). Before, each node's IFACE.conf.prev kept the config with them.
func TestRotateLeavesNoCopyOfTheOldKeys(t *testing.T) {
	for _, ssh := range []bool{false, true} {
		t.Run(map[bool]string{false: "without a timer", true: "confirmed over SSH"}[ssh], func(t *testing.T) {
			l := newLab(t, "pve1", "nas", "pi")
			if ssh {
				l.reach("pve1", "nas")
			}
			l.apply(pskNet, Options{})
			// A second apply, so that every node has a .prev.
			l.apply(strings.Replace(pskNet, "psk: true", "psk: true, keepalive: 25", 1), Options{})
			if _, err := os.Stat(filepath.Join(l.fakes["pve1"].Dir, "wg-lab.conf.prev")); err != nil {
				t.Fatalf("no .prev before the rotation: %v", err)
			}
			key, _ := os.ReadFile(filepath.Join(l.fakes["pve1"].Dir, "wg-lab.key"))
			old := map[string]string{
				"pve1's private key":      strings.TrimSpace(string(key)),
				"the key of pve1 and nas": l.psk("pve1", "nas"),
				"the key of pve1 and pi":  l.psk("pve1", "pi"),
			}
			kept := l.psk("nas", "pi")

			l.apply(strings.Replace(pskNet, "psk: true", "psk: true, keepalive: 25", 1), Options{Rotate: []string{"pve1"}})
			for name, f := range l.fakes {
				entries, err := os.ReadDir(f.Dir)
				if err != nil {
					t.Fatal(err)
				}
				for _, en := range entries {
					b, _ := os.ReadFile(filepath.Join(f.Dir, en.Name()))
					for what, secret := range old {
						if secret == "" {
							t.Fatalf("%s is empty", what)
						}
						if strings.Contains(string(b), secret) {
							t.Errorf("%s on %s still holds %s", en.Name(), name, what)
						}
					}
				}
			}
			// What wasn't replaced is still in use.
			if l.psk("nas", "pi") != kept || !strings.Contains(l.conf("pi", "wg-lab"), kept) {
				t.Error("the key of nas and pi, which wasn't replaced, changed")
			}
		})
	}
}
