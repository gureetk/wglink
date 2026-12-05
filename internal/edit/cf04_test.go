package edit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/state"
)

// CF-04, D3: an inventory edit holds the inventory's lock from before it
// reads wglink.yaml until it has written it.
func TestChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, config.FileName)
	if err := os.WriteFile(path, []byte(base), 0o644); err != nil {
		t.Fatal(err)
	}
	err := Change(dir, func(doc *config.Doc, inv *config.Inventory) error {
		// Held while the change is made: nobody else gets it.
		if _, err := state.Lock(dir); err == nil || !strings.Contains(err.Error(), "another wglink is changing") {
			t.Errorf("the lock isn't held during the change: %v", err)
		}
		return AddNode(doc, inv, "pi", Node{SSH: "pi@pi"})
	})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := config.Load(path)
	if err != nil || inv.Nodes["pi"] == nil {
		t.Fatalf("after Change: %v, nodes %v", err, inv.NodeNames())
	}
	// Given back afterwards.
	unlock, err := state.Lock(dir)
	if err != nil {
		t.Fatalf("the lock is still held after Change: %v", err)
	}

	// With the lock taken by another command, Change doesn't even read.
	before, _ := os.ReadFile(path)
	err = Change(dir, func(*config.Doc, *config.Inventory) error {
		t.Error("the change ran without the lock")
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "another wglink is changing "+dir) {
		t.Errorf("Change with the lock taken: %v", err)
	}
	unlock()

	// A change that fails saves nothing and gives the lock back.
	boom := errors.New("boom")
	if err := Change(dir, func(doc *config.Doc, _ *config.Inventory) error {
		doc.RemoveNode("nas")
		return boom
	}); !errors.Is(err, boom) {
		t.Errorf("Change = %v, want the change's error", err)
	}
	// So does one whose result isn't a valid inventory.
	if err := Change(dir, func(doc *config.Doc, _ *config.Inventory) error {
		doc.RemoveNode("pve1") // still a member of lab
		return nil
	}); err == nil {
		t.Error("Change saved an inventory that isn't valid")
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Errorf("a refused change was written:\n%s", after)
	}
	if unlock, err := state.Lock(dir); err != nil {
		t.Errorf("a failed Change kept the lock: %v", err)
	} else {
		unlock()
	}
}
