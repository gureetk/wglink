package cli

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// F-01: a hub that something other than wglink restarted, here with
// "wg-quick down" and "up" by hand, doesn't forward. plan lists it as a
// live change and --exit-code counts it; status notes it, in --json too,
// and its --exit-code counts it; apply turns forwarding on.
func TestHubThatDoesNotForward(t *testing.T) {
	dir, fakes := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "pi", "--name", "lab", "--hub", "pve1")
	wg(t, dir, "apply", "--yes")
	for _, f := range fakes {
		f.WriteStub("now", "1700000100")
		f.WriteStub("handshake", "1700000090")
	}
	if _, err := runCLI("--dir", dir, "plan", "--exit-code"); err != nil {
		t.Fatalf("plan --exit-code = %v after the apply", err)
	}
	if out, err := runCLI("--dir", dir, "status", "--no-ping", "--exit-code"); err != nil {
		t.Fatalf("status --exit-code = %v after the apply:\n%s", err, out)
	}
	hub := fakes["pve1"]
	hub.WgQuick("down", "wg-lab")
	hub.WgQuick("up", "wg-lab")

	out, err := runCLI("--dir", dir, "status", "--no-ping", "--exit-code")
	if code(err) != 2 || !strings.Contains(out, "pve1  10.99.0.1       up, forwarding is off\n") || !strings.Contains(out, "pve1's wg-lab is a hub that doesn't forward") {
		t.Errorf("status --exit-code = %v:\n%s", err, out)
	}
	var got statusOut
	if err := json.Unmarshal([]byte(wg(t, dir, "status", "--json", "--no-ping")), &got); err != nil {
		t.Fatal(err)
	}
	for _, m := range got.Networks[0].Members {
		if want := map[string][]string{"pve1": {"ipv4"}}[m.Node]; !slices.Equal(m.ForwardingOff, want) {
			t.Errorf("json: %s: forwarding_off %q", m.Node, m.ForwardingOff)
		}
	}
	if j := wg(t, dir, "status", "--json", "--no-ping"); !strings.Contains(j, `"forwarding_off": [
            "ipv4"
          ]`) || strings.Count(j, "forwarding_off") != 1 {
		t.Errorf("json:\n%s", j)
	}

	out, err = runCLI("--dir", dir, "plan", "--exit-code")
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
	if out, err := runCLI("--dir", dir, "status", "--no-ping", "--exit-code"); err != nil || strings.Contains(out, "forward") {
		t.Errorf("status --exit-code = %v after the repair:\n%s", err, out)
	}
}
