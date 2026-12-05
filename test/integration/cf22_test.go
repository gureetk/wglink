//go:build integration

package integration

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestConfigKeyGone (CF-22) runs with the real wg and wg-quick. alpha's
// config loses its PrivateKey line, by hand, and then gets a damaged one.
// The text plan compares leaves the key out, so before, plan said
// everything was up to date, and the interface came up without its key at
// its next start. Now plan says what is wrong without showing the line,
// apply writes the config again, and the interface starts from it. Then
// alpha's key file goes: plan says why alpha gets a new key and warns that
// the state file's is replaced, and after apply both ends use the new one.
func TestConfigKeyGone(t *testing.T) {
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.wglink("connect", "alpha", "bravo", "--name", "lab")
	l.wglink("apply", "--yes")
	addrs := l.addrs("lab")
	conf := l.nodeFile("alpha", "wg-lab.conf")
	path := filepath.Join(l.nodes["alpha"].wgDir, "wg-lab.conf")

	for _, tc := range []struct{ name, sed, reason string }{
		{"taken out", "/^PrivateKey = /d", "put back the private key its config lacks"},
		{"damaged", "s/^PrivateKey = .*/PrivateKey = not-a-key/", "replace a private key in its config that wg can't read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l.root("sed", "-i", tc.sed, path)
			plan := l.wglink("plan")
			if !strings.Contains(plan, tc.reason) || strings.Contains(plan, "not-a-key") || strings.Contains(plan, "Everything is up to date") {
				t.Errorf("plan:\n%s", plan)
			}
			l.wglink("apply", "--yes")
			if got := l.nodeFile("alpha", "wg-lab.conf"); got != conf {
				t.Errorf("alpha's config:\n%s\nwant:\n%s", got, conf)
			}
			l.mustOn("alpha", "wg-quick", "down", "wg-lab")
			l.mustOn("alpha", "wg-quick", "up", "wg-lab")
			l.pingAll([]string{"alpha", "bravo"}, addrs)
			if plan := l.wglink("plan"); !strings.Contains(plan, "Everything is up to date.") {
				t.Errorf("plan after apply:\n%s", plan)
			}
		})
	}

	t.Run("key file gone", func(t *testing.T) {
		old := strings.TrimSpace(l.mustOn("alpha", "wg", "show", "wg-lab", "public-key"))
		l.root("rm", filepath.Join(l.nodes["alpha"].wgDir, "wg-lab.key"))
		plan := l.wglink("plan")
		if !strings.Contains(plan, "new key, as its key file is gone") || !strings.Contains(plan, "alpha's key file for wg-lab is gone, though the state file records its key") {
			t.Errorf("plan:\n%s", plan)
		}
		l.wglink("apply", "--yes")
		now := strings.TrimSpace(l.mustOn("alpha", "wg", "show", "wg-lab", "public-key"))
		if now == old || !strings.Contains(l.mustOn("bravo", "wg", "show", "wg-lab", "peers"), now) {
			t.Errorf("alpha's key %s, was %s", now, old)
		}
		l.pingAll([]string{"alpha", "bravo"}, addrs)
	})
}
