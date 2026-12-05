package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/state"
)

// asOldName makes lab's interface look as an older version left it, named
// old instead of wg-lab: in wglink.yaml, in the state file and on the
// members' fakes.
func asOldName(t *testing.T, dir string, fakes map[string]*nodetest.Fake, old string, members ...string) {
	t.Helper()
	path := filepath.Join(dir, config.FileName)
	yaml, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(yaml), "  lab:\n", "  lab:\n    iface: "+old+"\n", 1)
	if edited == string(yaml) {
		t.Fatalf("no lab in:\n%s", yaml)
	}
	if err := os.WriteFile(path, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := state.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Networks["lab"].Iface = old
	if err := st.Save(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range members {
		f := fakes[name]
		for _, file := range []string{".conf", ".key"} {
			if err := os.Rename(filepath.Join(f.Dir, "wg-lab"+file), filepath.Join(f.Dir, old+file)); err != nil {
				t.Fatal(err)
			}
		}
		for _, file := range []string{"up/wg-lab", "active/wg-quick@wg-lab.service"} {
			to := strings.Replace(file, "wg-lab", old, 1)
			if err := os.Rename(filepath.Join(f.Stub, file), filepath.Join(f.Stub, to)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestRenameOldName: decision D1 makes wglink refuse an iface older
// versions took. "net set --iface" renames it, and an apply that stops
// after removing the old interfaces is run again: every member keeps its
// address (CF-20).
func TestRenameOldName(t *testing.T) {
	dir, fakes := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "pi", "--name", "lab")
	wg(t, dir, "apply", "--yes")
	wg(t, dir, "net", "leave", "lab", "pve1")
	wg(t, dir, "apply", "--yes") // nas and pi keep .2 and .3; .1 is free
	asOldName(t, dir, fakes, "wg.lab", "nas", "pi")

	wgErr(t, dir, `iface: "wg.lab" must be`, "plan")
	if out := wg(t, dir, "net", "set", "lab", "--iface", "wglab"); !strings.Contains(out, "Updated lab.") {
		t.Errorf("net set:\n%s", out)
	}
	out := wg(t, dir, "plan")
	for _, want := range []string{"wg.lab", "interface renamed to wglab", "+ nas  10.99.0.2", "+ pi   10.99.0.3"} {
		if !strings.Contains(out, want) {
			t.Errorf("plan lacks %q:\n%s", want, out)
		}
	}

	// nas's new interface fails to start, after both old ones are gone.
	fakes["nas"].WriteStub("fail", "")
	if out, err := runCLI("--dir", dir, "apply", "--yes"); err == nil {
		t.Fatalf("the rename apply didn't fail:\n%s", out)
	}
	for _, name := range []string{"nas", "pi"} {
		if _, err := os.Stat(filepath.Join(fakes[name].Dir, "wg.lab.conf")); !os.IsNotExist(err) {
			t.Fatalf("%s still has wg.lab.conf: %v", name, err)
		}
	}
	os.Remove(filepath.Join(fakes["nas"].Stub, "fail"))

	wg(t, dir, "apply", "--yes")
	out = wg(t, dir, "net", "show", "lab")
	for _, want := range []string{"interface  wglab", "nas      10.99.0.2", "pi       10.99.0.3"} {
		if !strings.Contains(out, want) {
			t.Errorf("net show lacks %q:\n%s", want, out)
		}
	}
	for name, addr := range map[string]string{"nas": "10.99.0.2", "pi": "10.99.0.3"} {
		c, _ := os.ReadFile(filepath.Join(fakes[name].Dir, "wglab.conf"))
		if !strings.Contains(string(c), "Address = "+addr+"/24\n") {
			t.Errorf("%s's wglab:\n%s", name, c)
		}
	}
	if out := wg(t, dir, "plan"); !strings.Contains(out, "Everything is up to date.") {
		t.Errorf("plan after the rename:\n%s", out)
	}
}

// TestNetSetChecksTheResult: net set reads wglink.yaml without checking it
// first, so it can correct what the check refuses, and checks the result
// before it saves anything.
func TestNetSetChecksTheResult(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, config.FileName)
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func() string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	const two = "version: 1\nnodes:\n  a: {local: true, endpoint: none}\n  b: {ssh: b}\nnetworks:\n  lab:\n    iface: wg.lab\n    members: [a, b]\n  other:\n    iface: wg+other\n    members: [a, b]\n"

	write(two)
	// Another setting, or the other network's name alone, leaves a name
	// the check refuses: nothing is saved.
	wgErr(t, dir, `network lab: iface: "wg.lab" must be`, "net", "set", "lab", "--mtu", "1400")
	wgErr(t, dir, `network other: iface: "wg+other" must be`, "net", "set", "lab", "--iface", "wglab")
	if read() != two {
		t.Errorf("a refused net set changed wglink.yaml:\n%s", read())
	}
	wgErr(t, dir, `no network named ghost (see "wglink net list")`, "net", "set", "ghost", "--iface", "x")
	wgErr(t, dir, `network lab: iface: "-x" must be`, "net", "set", "lab", "--iface=-x")

	write(strings.Replace(two, "    iface: wg+other\n", "", 1))
	wg(t, dir, "net", "set", "lab", "--iface", "wglab")
	if got := read(); !strings.Contains(got, "iface: wglab") || strings.Contains(got, "wg.lab") {
		t.Errorf("after net set:\n%s", got)
	}
	write(strings.Replace(two, "    iface: wg+other\n", "", 1))
	wg(t, dir, "net", "set", "lab", "--iface", "auto")
	if got := read(); strings.Contains(got, "iface") {
		t.Errorf("after net set --iface auto:\n%s", got)
	}
	if _, err := config.Load(path); err != nil {
		t.Errorf("net set saved an inventory that doesn't load: %v", err)
	}

	// What isn't an inventory at all is still refused when read.
	write("version: 1\nnetworks:\n  lab: {ifacee: wg0}\n")
	wgErr(t, dir, "ifacee", "net", "set", "lab", "--iface", "wglab")
}
