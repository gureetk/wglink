//go:build integration

package integration

import (
	"path/filepath"
	"strings"
	"testing"
)

// CF-15 with the real wg, wg-quick and wireguard-go (the Stage 4
// sign-off's TestSignoffCF15 and TestSignoffCF15KeyFileGone). Nothing here
// prints a key: the two ends' keys are compared, never logged.

// TestScopedApplyAfterAStoppedApply makes an apply store new preshared
// keys and stop (bravo's psk.sh fails, or alpha's write does), then applies
// one member alone, with its peer reached or not. The pair must still
// share one key and the tunnel work; then an apply of both settles it.
func TestScopedApplyAfterAStoppedApply(t *testing.T) {
	for _, tc := range []struct {
		name         string
		psk          bool   // the network had preshared keys before
		fail, marker string // the node whose script fails, and which script
		scope        string // then applied alone
		down         bool   // the other member unreachable meanwhile
	}{
		{"keys turned on, stored on alpha, bravo reached", false, "bravo", "WG_PSKS=", "alpha", false},
		{"keys turned on, stored on alpha, bravo down", false, "bravo", "WG_PSKS=", "alpha", true},
		{"new key for the pair, stored on alpha, bravo reached", true, "bravo", "WG_PSKS=", "alpha", false},
		{"new key for the pair, stored on alpha, bravo down", true, "bravo", "WG_PSKS=", "alpha", true},
		{"new key for the pair, stored on both, loaded on neither", true, "alpha", "WG_CONFIG=", "bravo", false},
		{"keys turned on, stored on both, loaded on neither, alpha down", false, "alpha", "WG_CONFIG=", "bravo", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t)
			l.addExecNode("alpha", 1)
			l.addExecNode("bravo", 2)
			args := []string{"connect", "alpha", "bravo", "--name", "lab"}
			if tc.psk {
				args = append(args, "--psk")
			}
			l.wglink(args...)
			l.wglink("apply", "--yes")
			addrs := l.addrs("lab")
			if tc.psk {
				// The pair's key files differ, so the next apply makes them a new one.
				l.root("rm", filepath.Join(l.nodes["alpha"].wgDir, "wg-lab.psk.bravo"))
			} else {
				l.wglink("net", "set", "lab", "--psk")
			}
			back := l.failsScript(tc.fail, tc.marker)
			out, err := l.tryWglink("apply", "--yes")
			back()
			if err == nil {
				t.Fatalf("the apply didn't stop:\n%s", out)
			}
			other := map[string]string{"alpha": "bravo", "bravo": "alpha"}[tc.scope]
			up := func() {}
			if tc.down {
				up = l.unreachableFor(other)
			}
			out, err = l.tryWglink("apply", "--yes", "--node", tc.scope)
			up()
			if err != nil {
				t.Errorf("apply --node %s: %v\n%s", tc.scope, err, out)
			}
			if strings.Contains(out, "load the preshared key for") || !strings.Contains(out, tc.scope+" doesn't load the preshared key it has stored for "+other) {
				t.Errorf("apply --node %s loads a key its peer doesn't run, or doesn't warn that it keeps its own:\n%s", tc.scope, out)
			}
			if agree, _ := l.pskAgree(t, "wg-lab", "alpha", "bravo"); !agree {
				t.Errorf("after apply --node %s, alpha and bravo run different preshared keys", tc.scope)
			}
			l.pingAll([]string{"alpha", "bravo"}, addrs)

			l.wglink("apply", "--yes")
			if agree, none := l.pskAgree(t, "wg-lab", "alpha", "bravo"); !agree || none {
				t.Errorf("after an apply of both: same key %v, none %v", agree, none)
			}
			if out := l.wglink("plan"); !strings.Contains(out, "Everything is up to date.") || strings.Contains(out, "warning") {
				t.Errorf("plan at the end:\n%s", out)
			}
			l.pingAll([]string{"alpha", "bravo"}, addrs)
		})
	}
}

// TestScopedApplyWithoutAKeyFile: alpha's preshared key file for bravo is
// deleted (by hand, or a restore without it), and an apply that writes
// alpha alone follows. alpha keeps the key its config has, which bravo
// runs too; it used to drop it, and the pair parted.
func TestScopedApplyWithoutAKeyFile(t *testing.T) {
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.wglink("connect", "alpha", "bravo", "--name", "lab", "--psk")
	l.wglink("apply", "--yes")
	addrs := l.addrs("lab")
	l.root("rm", filepath.Join(l.nodes["alpha"].wgDir, "wg-lab.psk.bravo"))
	l.wglink("net", "set", "lab", "--mtu", "1380")
	out, err := l.tryWglink("apply", "--yes", "--node", "alpha")
	if err != nil || strings.Contains(out, "preshared key off") || !strings.Contains(out, "different preshared keys") {
		t.Errorf("apply --node alpha drops the key it shares with bravo, or doesn't warn that the two differ: %v\n%s", err, out)
	}
	if agree, none := l.pskAgree(t, "wg-lab", "alpha", "bravo"); !agree || none {
		t.Errorf("after apply --node alpha: same key %v, none %v", agree, none)
	}
	l.pingAll([]string{"alpha", "bravo"}, addrs)
	l.wglink("apply", "--yes")
	if agree, none := l.pskAgree(t, "wg-lab", "alpha", "bravo"); !agree || none {
		t.Errorf("after an apply of both: same key %v, none %v", agree, none)
	}
	if out := l.wglink("plan"); !strings.Contains(out, "Everything is up to date.") || strings.Contains(out, "warning") {
		t.Errorf("plan at the end:\n%s", out)
	}
	// bravo was restarted and alpha changed live: alpha's session is
	// bravo's old one until bravo makes a new handshake, so bravo pings first.
	l.ping("bravo", addrs["alpha"])
	l.pingAll([]string{"alpha", "bravo"}, addrs)
}
