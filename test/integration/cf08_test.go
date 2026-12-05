//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// backupsOf lists the copies state rebuild kept of the state file.
func backupsOf(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "wglink.state.json*.bak"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestStateRebuildWithRealTools (CF-08): state rebuild with every node up,
// with one that can't be reached, with a damaged state file, with both,
// and with no node reachable. What rebuild can't read keeps its record;
// it asks before it saves when it had less to go by, and without a
// terminal it stops and names --yes; it keeps a copy only of a file it
// changes.
func TestStateRebuildWithRealTools(t *testing.T) {
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.addExecNode("charlie", 3)
	l.wglink("connect", "alpha", "bravo", "charlie", "--name", "lab")
	l.wglink("connect", "alpha", "bravo", "--name", "web")
	l.wglink("apply", "--yes")
	orig := l.inventoryFile("wglink.state.json")
	path := filepath.Join(l.dir, "wglink.state.json")

	t.Run("every node up", func(t *testing.T) {
		ll := l.in(t)
		ll.wglink("state", "rebuild")
		if got := ll.inventoryFile("wglink.state.json"); got != orig {
			t.Errorf("rebuild with every node up changed the state file:\n%s\nwas:\n%s", got, orig)
		}
		if b := backupsOf(t, ll.dir); len(b) != 0 {
			t.Errorf("rebuild kept a copy of a file it didn't change: %v", b)
		}
	})

	t.Run("charlie unreachable", func(t *testing.T) {
		ll := l.in(t)
		back := ll.unreachableFor("charlie")
		// Standard input is /dev/null here, which isn't a terminal.
		if out, err := ll.tryWglink("state", "rebuild"); err == nil || !strings.Contains(out, "--yes") {
			t.Errorf("rebuild with a node down, without a terminal: %v\n%s", err, out)
		}
		if got := ll.inventoryFile("wglink.state.json"); got != orig {
			t.Errorf("the state file changed although rebuild didn't get an answer")
		}
		ll.wglink("state", "rebuild", "--yes")
		if got := ll.inventoryFile("wglink.state.json"); got != orig {
			t.Errorf("rebuild with charlie down lost something:\n%s\nwas:\n%s", got, orig)
		}
		back()
		if out, err := ll.tryWglink("plan"); err != nil || !strings.Contains(out, "Everything is up to date.") {
			t.Errorf("plan after: %v\n%s", err, out)
		}
	})

	t.Run("damaged state file", func(t *testing.T) {
		ll := l.in(t)
		damaged := orig[:len(orig)/2]
		if err := os.WriteFile(path, []byte(damaged), 0o600); err != nil {
			t.Fatal(err)
		}
		// The copy keeps the file's mode, which WriteFile leaves as it was.
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := ll.tryWglink("plan"); err == nil || !strings.Contains(out, "wglink state rebuild") {
			t.Errorf("plan with a damaged state file doesn't point at rebuild: %v\n%s", err, out)
		}
		if out, err := ll.tryWglink("state", "rebuild"); err == nil || !strings.Contains(out, "--yes") {
			t.Errorf("rebuild of a damaged file, without a terminal: %v\n%s", err, out)
		}
		ll.wglink("state", "rebuild", "--yes")
		b := backupsOf(t, ll.dir)
		if len(b) != 1 {
			t.Fatalf("copies: %v", b)
		}
		if kept, _ := os.ReadFile(b[0]); string(kept) != damaged {
			t.Errorf("the copy isn't the damaged file")
		}
		if fi, err := os.Stat(b[0]); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("the copy's mode: %v, %v", fi.Mode(), err)
		}
		if got := ll.inventoryFile("wglink.state.json"); got != orig {
			t.Errorf("the rebuilt file differs from the one before the damage:\n%s\nwas:\n%s", got, orig)
		}
		if out, err := ll.tryWglink("plan"); err != nil || !strings.Contains(out, "Everything is up to date.") {
			t.Errorf("plan after: %v\n%s", err, out)
		}
		os.Remove(b[0])
	})

	t.Run("damaged state file and charlie unreachable", func(t *testing.T) {
		ll := l.in(t)
		was := ll.recorded("lab")["charlie"]
		if err := os.WriteFile(path, []byte("{\"version\": 1, \"networks\": "), 0o644); err != nil {
			t.Fatal(err)
		}
		back := ll.unreachableFor("charlie")
		ll.wglink("state", "rebuild", "--yes")
		back()
		// charlie comes from its peers' configs, its key too.
		if got := ll.recorded("lab")["charlie"]; got != was {
			t.Errorf("charlie from its peers: %+v, was %+v", got, was)
		}
		ll.wglink("apply", "--yes")
		ll.consistent(t, "lab", []string{"alpha", "bravo", "charlie"})
		ll.consistent(t, "web", []string{"alpha", "bravo"})
		if b := backupsOf(t, ll.dir); len(b) != 1 {
			t.Errorf("copies: %v", b)
		}
	})

	t.Run("every node unreachable", func(t *testing.T) {
		ll := l.in(t)
		before := ll.inventoryFile("wglink.state.json")
		var backs []func()
		for _, n := range []string{"alpha", "bravo", "charlie"} {
			backs = append(backs, ll.unreachableFor(n))
		}
		out := ll.wglink("state", "rebuild", "--yes")
		for _, back := range backs {
			back()
		}
		if got := ll.inventoryFile("wglink.state.json"); got != before {
			t.Errorf("rebuild with every node down changed the state file:\n%s\nwas:\n%s", got, before)
		}
		if strings.Contains(out, "not set up on any member") {
			t.Errorf("rebuild says a network it couldn't read isn't set up:\n%s", out)
		}
	})
}
