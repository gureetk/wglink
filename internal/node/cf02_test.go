package node

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/knownfail"
	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/wgconf"
)

// Red tests for CF-02: scripts act on whatever link has the interface's
// name. Each runs under knownfail until Stage 2.

// TestWriteLeavesForeignInterface: wg-lab is up but has no config in the
// config directory, so wglink didn't make it. write.sh installs its config
// and then takes the running interface down to start its own (restart), or
// loads its peers into it (live).
func TestWriteLeavesForeignInterface(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	for _, mode := range []wgconf.Change{wgconf.Restart, wgconf.Live} {
		name := map[wgconf.Change]string{wgconf.Restart: "restart", wgconf.Live: "live"}[mode]
		t.Run(name, func(t *testing.T) {
			want := knownfail.Message("Write took over a running wg-lab", "Write ran", "Write installed wg-lab.conf")
			knownfail.Run(t, "CF-02", 2, want, func(t testing.TB) {
				f := nodetest.New(t, shell, 0)
				n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
				if _, _, err := n.EnsureKey(ctx, "wg-lab"); err != nil {
					t.Fatal(err)
				}
				f.SetUp("wg-lab", false)
				if _, err := n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false), Mode: mode}); err == nil {
					t.Error("Write took over a running wg-lab it didn't create")
				}
				for _, cmd := range []string{"wg-quick down wg-lab", "wg syncconf wg-lab"} {
					if strings.Contains(f.Log(), cmd) {
						t.Errorf("Write ran %q:\n%s", cmd, f.Log())
					}
				}
				if _, err := os.Stat(filepath.Join(f.Dir, "wg-lab.conf")); err == nil {
					t.Error("Write installed wg-lab.conf")
				}
			})
		})
	}
	// Control: with --adopt, replacing it is what was asked for.
	t.Run("adopt", func(t *testing.T) {
		f := nodetest.New(t, shell, 0)
		n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
		n.EnsureKey(ctx, "wg-lab")
		f.SetUp("wg-lab", false)
		if _, err := n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false), Adopt: true}); err != nil {
			t.Errorf("Write with Adopt: %v", err)
		}
	})
}

// TestRemoveLeavesOtherLinks: the inventory named a link that isn't
// WireGuard (here a tun device). remove.sh deletes whatever link has the
// name, with or without a managed config: the second case is the one
// CF-02 traces, a write that failed at load and left its config, then a
// rename of the network's interface that removes the old name.
func TestRemoveLeavesOtherLinks(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	for _, managed := range []bool{false, true} {
		name := map[bool]string{false: "no config", true: "a managed config"}[managed]
		t.Run(name, func(t *testing.T) {
			knownfail.Run(t, "CF-02", 2, knownfail.Message("Remove deleted tun0"), func(t testing.TB) {
				f := nodetest.New(t, shell, 0)
				n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
				if managed {
					f.WriteFile("tun0.conf", string(rendered(false)))
				}
				f.SetLink("tun0", "tun")
				err := n.Remove(ctx, "tun0")
				if !f.Up("tun0") {
					t.Errorf("Remove deleted tun0, which is a tun link, not WireGuard (Remove returned %v)", err)
				}
			})
		})
	}
}
