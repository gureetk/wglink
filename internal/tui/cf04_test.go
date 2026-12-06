//go:build ui

package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/edit"
	"github.com/gureetk/wglink/internal/engine"
	"github.com/gureetk/wglink/internal/nodetest"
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

// TestFormsLockBeforeTheyRead: a form takes the lock before it reads
// wglink.yaml, so what it reads is what no other command is changing.
// With the lock held and wglink.yaml half-written, as another command
// leaves it while it saves, a form says the inventory is busy, not that
// the file is broken (Stage 3 sign-off, suggestion 5: mutation S04).
func TestFormsLockBeforeTheyRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, config.FileName)
	if err := os.WriteFile(path, []byte("version: 1\nnodes:\n  pve1: {ssh: "), 0o644); err != nil {
		t.Fatal(err)
	}
	unlock, err := state.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	be := Engine(dir)
	if err := be.AddNode("pi", edit.Node{SSH: "pi@pi"}); err == nil || !strings.Contains(err.Error(), "another wglink is changing") {
		t.Errorf("AddNode with the lock taken: %v", err)
	}
	if _, err := be.Connect(edit.Connection{Nodes: []string{"pve1", "nas"}}); err == nil || !strings.Contains(err.Error(), "another wglink is changing") {
		t.Errorf("Connect with the lock taken: %v", err)
	}
}

// TestTheDashboardAppliesThePlanItShowed: the dashboard's Apply carries
// out the plan on screen with the session that made it, which compares
// wglink.yaml and the state file with what the plan was made from. After
// an edit made while the plan was on screen it stops with a
// *engine.ChangedError and changes nothing, as "wglink apply" does at its
// prompt (Stage 3 sign-off, suggestion 5: mutation S05).
func TestTheDashboardAppliesThePlanItShowed(t *testing.T) {
	shell := nodetest.Shell(t)
	dir := t.TempDir()
	path := filepath.Join(dir, config.FileName)
	fakes := map[string]*nodetest.Fake{}
	yaml := "version: 1\nnodes:\n"
	for i, name := range []string{"pve1", "nas"} {
		f := nodetest.New(t, shell, (i+1)*100)
		fakes[name] = f
		yaml += fmt.Sprintf("  %s: {exec: [%s], endpoint: 192.168.1.%d0, service: systemd}\n", name, f.Exec()[0], i+1)
	}
	yaml += "networks:\n  lab: {members: [pve1, nas]}\n"
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	be := Engine(dir)
	planned, err := be.Plan(context.Background(), "lab")
	if err != nil || len(planned.Problems) > 0 || planned.Empty() {
		t.Fatalf("plan: %v, %+v", err, planned)
	}
	// Another command edits wglink.yaml while the plan is on screen.
	if err := os.WriteFile(path, []byte(yaml+"# edited\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = planned.Apply(context.Background(), func(string, ...any) {})
	var changed *engine.ChangedError
	if !errors.As(err, &changed) {
		t.Errorf("Apply after wglink.yaml changed: %v, want a *engine.ChangedError", err)
	}
	for name, f := range fakes {
		if _, err := os.Stat(filepath.Join(f.Dir, "wg-lab.conf")); err == nil {
			t.Errorf("Apply wrote wg-lab.conf on %s", name)
		}
	}
}
