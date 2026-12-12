package cli

import (
	"strings"
	"testing"
)

// F-01: a hub that something other than wglink restarted, here with
// "wg-quick down" and "up" by hand, doesn't forward. plan lists it as a
// live change and --exit-code counts it; apply turns forwarding on.
func TestHubThatDoesNotForward(t *testing.T) {
	dir, fakes := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "pi", "--name", "lab", "--hub", "pve1")
	wg(t, dir, "apply", "--yes")
	if _, err := runCLI("--dir", dir, "plan", "--exit-code"); err != nil {
		t.Fatalf("plan --exit-code = %v after the apply", err)
	}
	hub := fakes["pve1"]
	hub.WgQuick("down", "wg-lab")
	hub.WgQuick("up", "wg-lab")

	out, err := runCLI("--dir", dir, "plan", "--exit-code")
	if code(err) != 2 {
		t.Errorf("plan --exit-code = %v, want 2", err)
	}
	for _, want := range []string{"~ pve1", "forwarding is off, turn it on (live)", "0 to create, 1 to change live, 0 to restart, 0 to remove."} {
		if !strings.Contains(out, want) {
			t.Errorf("plan lacks %q:\n%s", want, out)
		}
	}
	out = wg(t, dir, "apply", "--yes")
	for _, want := range []string{"pve1: turned on forwarding for wg-lab", "Done."} {
		if !strings.Contains(out, want) {
			t.Errorf("apply lacks %q:\n%s", want, out)
		}
	}
	if got := hub.Forwarding("wg-lab", "ipv4"); got != "1" {
		t.Errorf("pve1's forwarding: %q", got)
	}
	if out, err := runCLI("--dir", dir, "plan", "--exit-code"); err != nil || !strings.Contains(out, "Everything is up to date.") {
		t.Errorf("plan --exit-code = %v after the repair:\n%s", err, out)
	}
}
