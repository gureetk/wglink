//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/knownfail"
)

// TestForeignInterface is a red test for CF-02 with real WireGuard: alpha
// already runs a wg-lab that wg-quick brought up from some other config
// than /etc/wireguard/wg-lab.conf, as a hand-made tunnel or another tool's
// would be. The plan calls it a new interface with no warning, and apply
// replaces it without --adopt: a new key, a new ifindex, and wglink's
// wg-lab.conf and wg-lab.key installed.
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
	index := l.ifindex("alpha", "wg-lab")
	l.wglink("connect", "alpha", "bravo", "--name", "lab")

	t.Run("plan", func(t *testing.T) {
		knownfail.Run(t, "CF-02", 2, knownfail.Message("plan named no problem with wg-lab on alpha"), func(t testing.TB) {
			out, err := l.tryWglink("plan")
			// A plan that couldn't reach alpha says nothing about its
			// wg-lab, whatever its problems say.
			if unreachable(out, "alpha") {
				t.Errorf("plan couldn't reach alpha (%v):\n%s", err, out)
				return
			}
			if !slices.ContainsFunc(planProblems(out), func(p string) bool {
				return strings.Contains(p, "alpha") && strings.Contains(p, "wg-lab")
			}) {
				t.Errorf("plan named no problem with wg-lab on alpha, which is up and not wglink's (%v):\n%s", err, out)
			}
		})
	})
	// Stage 2's exit condition: without --adopt, apply leaves a foreign
	// interface as it was. An error from apply is fine.
	t.Run("apply without --adopt", func(t *testing.T) {
		knownfail.Run(t, "CF-02", 2, knownfail.Message("apply without --adopt"), func(t testing.TB) {
			out, err := l.tryWglink("apply", "--yes")
			t.Logf("apply: %v\n%s", err, out)
			// What follows looks at alpha; a lab that can't reach it says
			// nothing about apply.
			if out, err := l.on("alpha", "true"); err != nil {
				t.Errorf("can't run commands on alpha: %v\n%s", err, out)
				return
			}
			if got, err := l.on("alpha", "wg", "show", "wg-lab", "public-key"); err != nil || strings.TrimSpace(got) != pub {
				t.Errorf("apply without --adopt replaced alpha's wg-lab key %s: now %q (%v)", pub, strings.TrimSpace(got), err)
			}
			if got, err := l.on("alpha", "cat", "/sys/class/net/wg-lab/ifindex"); err != nil || strings.TrimSpace(got) != index {
				t.Errorf("apply without --adopt recreated alpha's wg-lab: ifindex %q, was %s (%v)", strings.TrimSpace(got), index, err)
			}
			if got, err := l.on("alpha", "wg", "show", "wg-lab", "listen-port"); err != nil || strings.TrimSpace(got) != "51999" {
				t.Errorf("apply without --adopt changed alpha's wg-lab listen port: %q, was 51999 (%v)", strings.TrimSpace(got), err)
			}
			for _, f := range []string{"wg-lab.conf", "wg-lab.key"} {
				if _, err := l.tryRoot("test", "-e", filepath.Join(alpha.wgDir, f)); err == nil {
					t.Errorf("apply without --adopt installed /etc/wireguard/%s on alpha", f)
				}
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

// planProblems returns the lines plan lists under "problems".
func planProblems(out string) []string {
	_, rest, ok := strings.Cut(out, "problems (apply refuses until these are fixed)\n")
	if !ok {
		return nil
	}
	var lines []string
	for _, line := range strings.Split(rest, "\n") {
		if strings.TrimSpace(line) == "" {
			break
		}
		lines = append(lines, strings.TrimSpace(line))
	}
	return lines
}

// unreachable reports whether plan lists node as unreachable.
func unreachable(out, node string) bool {
	return regexp.MustCompile(`(?m)^\s+\S\s+` + regexp.QuoteMeta(node) + `\s.*\bunreachable\s*$`).MatchString(out)
}
