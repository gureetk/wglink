package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
)

// otherInventory makes one more inventory directory with some of a lab's
// fakes as its nodes: other people's wglink.yaml for the same machines.
func otherInventory(t *testing.T, fakes map[string]*nodetest.Fake, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	wg(t, dir, "init")
	for i, name := range names {
		wg(t, dir, "node", "add", name, "--exec", strings.Join(fakes[name].Exec(), " "),
			"--endpoint", fmt.Sprintf("192.168.1.%d0", i+1), "--service", "systemd", "--no-check")
	}
	return dir
}

// TestTwoInventories is CF-07 from the command line: two inventory
// directories with pve1 in both. Before, "apply --yes" in the second
// deleted the first one's wg-lab and its private key on pve1.
func TestTwoInventories(t *testing.T) {
	first, fakes := fakeLab(t)
	wg(t, first, "connect", "pve1", "nas", "--name", "lab")
	wg(t, first, "apply", "--yes")
	key, err := os.ReadFile(filepath.Join(fakes["pve1"].Dir, "wg-lab.key"))
	if err != nil {
		t.Fatal(err)
	}
	has := func(node, file string) bool {
		_, err := os.Stat(filepath.Join(fakes[node].Dir, file))
		return err == nil
	}

	second := otherInventory(t, fakes, "pve1", "pi")
	wg(t, second, "connect", "pve1", "pi", "--name", "home")
	out := wg(t, second, "plan")
	for _, want := range []string{"2 to create, 0 to change live, 0 to restart, 0 to remove.", "pve1: wg-lab there has wglink's marker", `"wglink apply --node pve1 --prune wg-lab" removes it`} {
		if !strings.Contains(out, want) {
			t.Errorf("the second inventory's plan lacks %q:\n%s", want, out)
		}
	}
	if out := wg(t, second, "apply", "--yes"); strings.Contains(out, "removed") || !strings.Contains(out, "Done.") {
		t.Errorf("the second inventory's apply:\n%s", out)
	}
	if now, _ := os.ReadFile(filepath.Join(fakes["pve1"].Dir, "wg-lab.key")); string(now) != string(key) || !has("pve1", "wg-lab.conf") || !fakes["pve1"].Up("wg-lab") {
		t.Error("the second inventory's apply changed wg-lab on pve1")
	}
	if out := wg(t, first, "plan"); !strings.Contains(out, "Everything is up to date.") || !strings.Contains(out, "pve1: wg-home there has wglink's marker") {
		t.Errorf("the first inventory's plan afterwards:\n%s", out)
	}

	// A third inventory with a network of the same name gets a problem,
	// not the first one's interface.
	third := otherInventory(t, fakes, "pve1", "pi")
	wg(t, third, "connect", "pve1", "pi", "--name", "lab")
	out, err = runCLI("--dir", third, "plan")
	if code(err) != 1 || !strings.Contains(out, "pve1: wg-lab.conf there has wglink's marker") || !strings.Contains(out, "--adopt") {
		t.Errorf("the third inventory's plan: %v\n%s", err, out)
	}
	if _, err := runCLI("--dir", third, "apply", "--yes"); code(err) != 1 {
		t.Errorf("the third inventory's apply = %v", err)
	}
	if conf, _ := os.ReadFile(filepath.Join(fakes["pve1"].Dir, "wg-lab.conf")); !strings.Contains(string(conf), "# nas\n") {
		t.Errorf("pve1's wg-lab.conf after the third inventory's apply:\n%s", conf)
	}

	// --prune removes what the warning names, where --node says.
	out = wg(t, first, "plan", "--prune", "wg-home")
	if !strings.Contains(out, "- pve1 wg-home   has wglink's marker, for a network named home, but isn't in this inventory's state file; removed because of --prune") ||
		!strings.Contains(out, "0 to create, 0 to change live, 0 to restart, 1 to remove.") {
		t.Errorf("the first inventory's plan --prune wg-home:\n%s", out)
	}
	if !has("pve1", "wg-home.conf") {
		t.Fatal("plan --prune removed wg-home")
	}
	if out := wg(t, first, "apply", "--yes", "--node", "pve1", "--prune", "wg-home"); !strings.Contains(out, "pve1: removed wg-home") {
		t.Errorf("the first inventory's apply --prune wg-home:\n%s", out)
	}
	if has("pve1", "wg-home.conf") || has("pve1", "wg-home.key") || !has("pve1", "wg-lab.conf") || !has("pi", "wg-home.conf") {
		t.Error("apply --node pve1 --prune wg-home didn't remove exactly wg-home on pve1")
	}
	for _, cmd := range []string{"plan", "apply"} {
		if _, err := runCLI("--dir", first, cmd, "--prune", "../wg0"); err == nil || !strings.Contains(err.Error(), "--prune") {
			t.Errorf("%s --prune ../wg0: %v", cmd, err)
		}
	}
}
