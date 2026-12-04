package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestNodeFloodsOutput (CF-18): a member that streams output is stopped
// once it passes wglink's limit and becomes a problem of the plan that
// says so, while the other members are planned as usual. Before, wglink
// kept all of it, for as long as the node went on.
func TestNodeFloodsOutput(t *testing.T) {
	dir, _ := fakeLab(t)
	flood := filepath.Join(t.TempDir(), "flood")
	// A probe of some 42 MB, then a minute's sleep.
	script := `#!/bin/sh
cat >/dev/null
echo '@probe 1'
echo '@uid 0'
echo '@section addr'
yes '|2: eth0    inet 192.168.1.10/24 scope global eth0' | head -n 800000
echo '@end'
exec sleep 60
`
	if err := os.WriteFile(flood, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	wg(t, dir, "node", "add", "big", "--exec", flood, "--endpoint", "192.168.1.40", "--no-check")
	wg(t, dir, "connect", "pve1", "nas", "big", "--name", "lab")

	start := time.Now()
	out, err := runCLI("--dir", dir, "plan")
	if code(err) != 1 {
		t.Errorf("plan = %v, want exit 1 for a problem", err)
	}
	for _, want := range []string{
		"exec " + flood + ": printed more than wglink takes from a node, so it was stopped (more than 32 MiB of output)",
		"+ pve1  10.99.0.1", "+ nas   10.99.0.2",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("plan lacks %q:\n%s", want, out)
		}
	}
	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("plan took %s", took.Round(time.Second))
	}
}
