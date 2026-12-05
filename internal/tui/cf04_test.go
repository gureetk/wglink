package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/edit"
	"github.com/gureetk/wglink/internal/state"
)

// CF-04, D3: the dashboard's forms change wglink.yaml under the
// inventory's lock, as the commands do. While another wglink holds it,
// such as an apply at work, they change nothing and say why.
func TestFormsTakeTheLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, config.FileName)
	yaml := "version: 1\nnodes:\n  pve1: {ssh: root@pve1}\n  nas: {ssh: admin@nas}\nnetworks: {}\n"
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	be := Engine(dir)

	unlock, err := state.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := be.AddNode("pi", edit.Node{SSH: "pi@pi"}); err == nil || !strings.Contains(err.Error(), "another wglink is changing") {
		t.Errorf("AddNode with the lock taken: %v", err)
	}
	if _, err := be.Connect(edit.Connection{Nodes: []string{"pve1", "nas"}}); err == nil || !strings.Contains(err.Error(), "another wglink is changing") {
		t.Errorf("Connect with the lock taken: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != yaml {
		t.Errorf("a form changed wglink.yaml without the lock:\n%s", got)
	}
	// Reading for the form itself needs no lock.
	if _, err := be.Inventory(); err != nil {
		t.Errorf("Inventory with the lock taken: %v", err)
	}
	unlock()

	if err := be.AddNode("pi", edit.Node{SSH: "pi@pi"}); err != nil {
		t.Fatal(err)
	}
	name, err := be.Connect(edit.Connection{Nodes: []string{"pve1", "pi"}})
	if err != nil || name != "pve1-pi" {
		t.Fatalf("Connect = %q, %v", name, err)
	}
	inv, err := config.Load(path)
	if err != nil || inv.Nodes["pi"] == nil || inv.Networks["pve1-pi"] == nil {
		t.Errorf("after the forms: %v", err)
	}
	if unlock, err := state.Lock(dir); err != nil {
		t.Errorf("a form kept the lock: %v", err)
	} else {
		unlock()
	}
}
