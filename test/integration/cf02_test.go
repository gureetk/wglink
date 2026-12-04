//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/knownfail"
)

// TestForeignInterface is a red test for CF-02 with real WireGuard: alpha
// already runs a wg-lab that wg-quick brought up from some other config
// than /etc/wireguard/wg-lab.conf, as a hand-made tunnel or another tool's
// would be. The plan calls it a new interface with no warning, and apply
// would replace it without --adopt.
func TestForeignInterface(t *testing.T) {
	l := newLab(t)
	alpha := l.netnsNode("alpha", 1)
	l.wglink("node", "add", "alpha", "--exec", alpha.run[0], "--endpoint", alpha.lan, "--service", "none")
	l.addExecNode("bravo", 2)
	// The config sits in a subdirectory: Ubuntu 26.04's AppArmor profile
	// lets wg-quick read configs only under /etc/wireguard.
	if err := os.MkdirAll(filepath.Join(alpha.wgDir, "vpn"), 0o700); err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(l.run("wg", "genkey"))
	l.writeFile(filepath.Join(alpha.wgDir, "vpn", "wg-lab.conf"), "[Interface]\nPrivateKey = "+key+"\nListenPort = 51999\n")
	l.mustOn("alpha", "wg-quick", "up", "/etc/wireguard/vpn/wg-lab.conf")
	pub := strings.TrimSpace(l.mustOn("alpha", "wg", "show", "wg-lab", "public-key"))
	l.wglink("connect", "alpha", "bravo", "--name", "lab")

	t.Run("plan", func(t *testing.T) {
		knownfail.Run(t, "CF-02", 2, knownfail.Message("plan found nothing wrong with alpha's wg-lab"), func(t testing.TB) {
			out, err := l.tryWglink("plan")
			if err == nil || !strings.Contains(out, "alpha") {
				t.Errorf("plan found nothing wrong with alpha's wg-lab, which is up and not wglink's (%v):\n%s", err, out)
			}
		})
	})
	// Control: --adopt takes it over.
	l.wglink("apply", "--yes", "--adopt")
	if got := strings.TrimSpace(l.mustOn("alpha", "wg", "show", "wg-lab", "public-key")); got == pub {
		t.Errorf("after apply --adopt, alpha's wg-lab still has the foreign key")
	}
	l.ping("bravo", l.addrs("lab")["alpha"])
}
