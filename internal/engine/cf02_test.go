package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/knownfail"
)

// TestUpWithoutConfig is a red test for CF-02: the marker protects config
// files only. When a node already runs wg-lab with no config in
// /etc/wireguard (from systemd-networkd, NetworkManager or
// "wg-quick up /root/vpn/wg-lab.conf"), the plan says "new interface" with
// no warning, and apply replaces that tunnel without --adopt.
func TestUpWithoutConfig(t *testing.T) {
	t.Run("without --adopt", func(t *testing.T) {
		knownfail.Run(t, "CF-02", 2, knownfail.Message("no problem with nas's wg-lab"), func(t testing.TB) {
			l := newLab(t, "pve1", "nas")
			l.fakes["nas"].SetUp("wg-lab", false)
			_, p := l.plan(labNet, Options{})
			if !slices.ContainsFunc(p.Problems, func(s string) bool { return strings.Contains(s, "nas") }) {
				t.Errorf("no problem with nas's wg-lab, which is up and has no wglink config:\n%s", render(p))
			}
		})
	})
	// Control: --adopt is how to take such an interface over.
	t.Run("with --adopt", func(t *testing.T) {
		l := newLab(t, "pve1", "nas")
		l.fakes["nas"].SetUp("wg-lab", false)
		if _, p := l.plan(labNet, Options{Adopt: true}); len(p.Problems) > 0 {
			t.Errorf("problems with --adopt: %v", p.Problems)
		}
	})
}
