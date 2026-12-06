package engine

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/edit"
	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/state"
)

// CF-04, decision D3: a command that changes nodes or the state file takes
// the inventory's lock first, reads wglink.yaml and the state file again,
// and stops if either is no longer what its plan was made from. The tests
// here run two sessions against one directory, as two wglink commands do.

// labFiles returns the lab's wglink.yaml and state file as they are now.
func (l *lab) files() (inv, st []byte) {
	l.t.Helper()
	inv, err := os.ReadFile(filepath.Join(l.dir, config.FileName))
	if err != nil {
		l.t.Fatal(err)
	}
	st, _ = os.ReadFile(filepath.Join(l.dir, state.FileName))
	return inv, st
}

// logs returns each fake's log of the commands it ran.
func (l *lab) logs() map[string]string {
	out := map[string]string{}
	for name, f := range l.fakes {
		out[name] = f.Log()
	}
	return out
}

// since returns what the fakes logged after before was taken, each line
// under its node's name, or "" if nothing ran on any node.
func (l *lab) since(before map[string]string) string {
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(l.fakes)) {
		if added := strings.TrimPrefix(l.fakes[name].Log(), before[name]); added != "" {
			b.WriteString(name + ":\n" + added)
		}
	}
	return b.String()
}

// staleErr reports the file a *ChangedError names, or fails.
func staleErr(t *testing.T, err error) string {
	t.Helper()
	var ce *ChangedError
	if !errors.As(err, &ce) {
		t.Fatalf("err = %v, want a *ChangedError", err)
	}
	if !strings.Contains(err.Error(), "changed since this command read it") || !strings.Contains(err.Error(), "run the command again") {
		t.Errorf("the error doesn't say what to do: %v", err)
	}
	return ce.File
}

// duringRuns has fn called once, at the n-th command the session runs on
// any node from now on (1 is the next): the moment another wglink command
// gets its turn while this one is at work.
func duringRuns(s *Session, n int, fn func()) {
	var mu sync.Mutex
	count := 0
	inner := s.newRunner
	s.newRunner = func(node *config.Node) (runner.Runner, error) {
		r, err := inner(node)
		if err != nil {
			return nil, err
		}
		return hookRunner{r, func() {
			mu.Lock()
			count++
			now := count == n
			mu.Unlock()
			if now {
				fn()
			}
		}}, nil
	}
}

type hookRunner struct {
	runner.Runner
	before func()
}

func (h hookRunner) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	h.before()
	return h.Runner.Run(ctx, argv, stdin)
}

const threeNet = base + "  lab: {members: [pve1, nas, pi]}\n"

// The finding's scenario: operator A waits at apply's prompt, operator B
// rotates the network's keys, A answers yes. A's plan holds the keys and
// the state from before B's run.
func TestApplyAfterAnotherCommandChangedTheState(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(labNet, Options{})

	// A plans: pi joins.
	a, pa := l.plan(threeNet, Options{})
	if pa.Empty() || len(pa.Problems) > 0 {
		t.Fatalf("A's plan:\n%s", render(pa))
	}
	// B rotates every key, and finishes.
	l.apply(threeNet, Options{Rotate: []string{"pve1", "nas"}})
	_, stB := l.files()
	logB := l.logs()
	nasB := l.conf("nas", "wg-lab")

	err := a.Apply(ctx, pa, func(string, ...any) {})
	if file := staleErr(t, err); file != state.FileName {
		t.Errorf("the error names %s, want %s", file, state.FileName)
	}
	if _, st := l.files(); !bytes.Equal(st, stB) {
		t.Errorf("A saved its state over B's:\n%s\nwant:\n%s", st, stB)
	}
	if ran := l.since(logB); ran != "" {
		t.Errorf("A ran commands on nodes:\n%s", ran)
	}
	if got := l.conf("nas", "wg-lab"); got != nasB {
		t.Errorf("A wrote nas's config from its older plan:\n%s\nwant:\n%s", got, nasB)
	}
	// B's work stands: nothing is left to do.
	if _, p := l.plan(threeNet, Options{}); !p.Empty() || len(p.Problems) > 0 {
		t.Errorf("plan after both:\n%s", render(p))
	}
	// A runs its command again, from what is there now, and that works.
	l.apply(threeNet, Options{Rotate: []string{"pi"}})
}

// A plan made before the state file existed is stale once another command
// has made one, and one made from a state file that is gone is stale too.
func TestApplyWhenTheStateFileCameOrWent(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	a, pa := l.plan(labNet, Options{})
	l.apply(labNet, Options{})
	logB := l.logs()
	if file := staleErr(t, a.Apply(ctx, pa, func(string, ...any) {})); file != state.FileName {
		t.Errorf("a state file that came: the error names %s", file)
	}
	if ran := l.since(logB); ran != "" {
		t.Errorf("A ran commands on nodes:\n%s", ran)
	}

	c, pc := l.plan(labNet, Options{Rotate: []string{"nas"}})
	logB = l.logs()
	if err := os.Remove(filepath.Join(l.dir, state.FileName)); err != nil {
		t.Fatal(err)
	}
	if file := staleErr(t, c.Apply(ctx, pc, func(string, ...any) {})); file != state.FileName {
		t.Errorf("a state file that went: the error names %s", file)
	}
	if _, err := os.Stat(filepath.Join(l.dir, state.FileName)); err == nil {
		t.Error("the stale apply wrote a state file")
	}
	if ran := l.since(logB); ran != "" {
		t.Errorf("C ran commands on nodes:\n%s", ran)
	}

	// An empty file is not "no file".
	d, pd := l.plan(labNet, Options{Adopt: true})
	if err := os.WriteFile(filepath.Join(l.dir, state.FileName), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if file := staleErr(t, d.Apply(ctx, pd, func(string, ...any) {})); file != state.FileName {
		t.Errorf("a state file that came, empty: the error names %s", file)
	}
}

// wglink.yaml edited while apply waits at its prompt: the plan was made
// from another inventory than the one that is there.
func TestApplyAfterTheInventoryChanged(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	a, pa := l.plan(labNet, Options{})
	// "wglink net join lab pi", or an editor.
	if err := os.WriteFile(filepath.Join(l.dir, config.FileName), []byte(threeNet), 0o644); err != nil {
		t.Fatal(err)
	}
	logBefore := l.logs()
	if file := staleErr(t, a.Apply(ctx, pa, func(string, ...any) {})); file != config.FileName {
		t.Errorf("the error names %s, want %s", file, config.FileName)
	}
	if ran := l.since(logBefore); ran != "" {
		t.Errorf("the stale apply ran commands on nodes:\n%s", ran)
	}
	if _, st := l.files(); st != nil {
		t.Errorf("the stale apply saved a state file:\n%s", st)
	}
	// Even a change that means nothing, such as a comment, counts: the
	// check compares the files, not what wglink makes of them.
	b, pb := l.plan(threeNet, Options{})
	if err := os.WriteFile(filepath.Join(l.dir, config.FileName), []byte(threeNet+"# a note\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	staleErr(t, b.Apply(ctx, pb, func(string, ...any) {}))
}

// One session can plan and apply again and again: what it saved itself is
// not a change by someone else.
func TestSessionKnowsItsOwnSaves(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	s := l.session(labNet)
	for i, opts := range []Options{{}, {Rotate: []string{"pve1"}}, {Rotate: []string{"nas"}}} {
		p, err := s.Plan(ctx, opts)
		if err != nil || len(p.Problems) > 0 {
			t.Fatalf("plan %d: %v %v", i, err, p.Problems)
		}
		if err := s.Apply(ctx, p, func(string, ...any) {}); err != nil {
			t.Fatalf("apply %d: %v", i, err)
		}
	}
}

// While one apply is at work on the nodes, nothing else gets the lock: not
// a second apply, an export, a rebuild or an inventory edit. Each says so
// and changes nothing. Reading goes on: plan needs no lock.
func TestOneCommandAtATime(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	yaml := withPhone(phoneKey, "pve1, nas, phone")
	l.apply(yaml, Options{})

	// B is planned before A starts, so its plan is as old as it gets.
	b, pb := l.plan(yaml, Options{Rotate: []string{"nas"}})
	ex, rb := l.session(yaml), l.session(yaml)

	// A rotates pve1's key and is held on pve1, inside "wg genkey".
	a, pa := l.plan(yaml, Options{Rotate: []string{"pve1"}})
	hold := l.fakes["pve1"].Hold("wg-genkey")
	done := make(chan error, 1)
	go func() { done <- a.Apply(ctx, pa, func(string, ...any) {}) }()
	hold.Reached()

	invBefore, stBefore := l.files()
	logBefore := l.logs()
	busy := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "another wglink is changing "+l.dir) {
			t.Errorf("%s while an apply runs: err = %v, want \"another wglink is changing ...\"", what, err)
		}
	}
	busy("apply", b.Apply(ctx, pb, func(string, ...any) {}))
	_, err := ex.Export(ctx, "lab", "phone", taken)
	busy("export", err)
	_, err = ex.ExportNewKey(ctx, "lab", "phone", phoneKey, taken)
	busy("export with a new key", err)
	_, err = rb.Rebuild(ctx, nil)
	busy("state rebuild", err)
	busy("an inventory edit", edit.Change(l.dir, func(doc *config.Doc, inv *config.Inventory) error {
		t.Error("the edit read the inventory while an apply held the lock")
		return nil
	}))
	if _, p := l.plan(yaml, Options{}); p == nil {
		t.Error("plan needs no lock")
	}
	if inv, st := l.files(); !bytes.Equal(inv, invBefore) || !bytes.Equal(st, stBefore) {
		t.Errorf("a command that didn't get the lock changed a file")
	}
	// Probes are all the others ran: no script that changes a node.
	for _, line := range strings.Split(l.since(logBefore), "\n") {
		for _, changing := range []string{"wg genkey", "wg syncconf", "wg-quick ", "systemctl restart", "systemctl enable"} {
			if strings.Contains(line, changing) {
				t.Errorf("a command without the lock ran %q on a node", line)
			}
		}
	}

	hold.Release()
	if err := <-done; err != nil {
		t.Fatalf("the apply that held the lock: %v", err)
	}
	// The lock is free again, and B's plan is stale by now.
	staleErr(t, b.Apply(ctx, pb, func(string, ...any) {}))
	if _, p := l.plan(yaml, Options{}); p.Exports() != 0 && !strings.Contains(render(p), "phone") {
		t.Errorf("plan after:\n%s", render(p))
	}
}

// export plans first, which reads the nodes, and takes the lock after. If
// another command saved the state file in between, export must not store
// keys on peers that match its older plan, nor save over that state.
func TestExportAfterAnotherCommandChangedTheState(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	yaml := strings.Replace(withPhone(phoneKey, "pve1, nas, phone"), "lab: {", "lab: {psk: true, ", 1)
	l.apply(yaml, Options{})

	s := l.session(yaml)
	var stOther []byte
	duringRuns(s, 1, func() {
		// Another wglink rotates pve1's key while this one probes.
		l.apply(yaml, Options{Rotate: []string{"pve1"}})
		_, stOther = l.files()
	})
	ex, err := s.Export(ctx, "lab", "phone", func(*Exported) error {
		t.Error("export gave out a config it didn't record")
		return nil
	})
	if file := staleErr(t, err); file != state.FileName {
		t.Errorf("the error names %s", file)
	}
	if ex != nil {
		t.Errorf("export returned a config all the same: %+v", ex)
	}
	if _, st := l.files(); !bytes.Equal(st, stOther) {
		t.Errorf("export saved its state over the other command's:\n%s\nwant:\n%s", st, stOther)
	}
	for _, peer := range []string{"pve1", "nas"} {
		if k := l.psk(peer, "phone"); k != "" {
			t.Errorf("export stored a preshared key for phone on %s", peer)
		}
	}
	// Run again, it works.
	if _, err := l.session(yaml).Export(ctx, "lab", "phone", taken); err != nil {
		t.Fatal(err)
	}
	if l.psk("pve1", "phone") == "" {
		t.Error("the second export stored no preshared key on pve1")
	}
}

// A device's new public key goes into wglink.yaml by the export that makes
// it, while that export holds the lock: not afterwards, over whatever is
// there by then.
func TestExportNewKey(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	yaml := withPhone("", "pve1, nas, phone")
	l.apply(yaml, Options{})

	// wglink.yaml changes while the export probes: nothing is recorded.
	s := l.session(yaml)
	other := yaml + "# someone's edit\n"
	duringRuns(s, 1, func() {
		if err := os.WriteFile(filepath.Join(l.dir, config.FileName), []byte(other), 0o644); err != nil {
			t.Error(err)
		}
	})
	_, stBefore := l.files()
	_, err := s.ExportNewKey(ctx, "lab", "phone", phoneKey, taken)
	if file := staleErr(t, err); file != config.FileName {
		t.Errorf("the error names %s", file)
	}
	if inv, st := l.files(); string(inv) != other || !bytes.Equal(st, stBefore) {
		t.Errorf("a refused export changed a file:\n%s\n%s", inv, st)
	}

	// Unchanged, it records the export and the key together, and holds
	// the lock while it writes wglink.yaml.
	s = l.session(yaml)
	ex, err := s.ExportNewKey(ctx, "lab", "phone", phoneKey, taken)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ex.Config), "[Interface]\nAddress = 10.99.0.3/24") {
		t.Errorf("config:\n%s", ex.Config)
	}
	inv, err := config.Load(filepath.Join(l.dir, config.FileName))
	if err != nil {
		t.Fatal(err)
	}
	if got := inv.Nodes["phone"].Manual.PubKey; got != phoneKey {
		t.Errorf("wglink.yaml has pubkey %q for phone, want the new one", got)
	}
	st, _ := state.Load(l.dir)
	if sm := st.Networks["lab"].Members["phone"]; sm == nil || sm.PubKey != phoneKey {
		t.Errorf("state = %+v", sm)
	}
	// The same session goes on: it knows the file it wrote.
	p, err := s.Plan(ctx, Options{})
	if err != nil || len(p.Problems) > 0 {
		t.Fatalf("plan: %v %v", err, p.Problems)
	}
	if err := s.Apply(ctx, p, func(string, ...any) {}); err != nil {
		t.Fatalf("apply by the session that exported: %v", err)
	}
	if !strings.Contains(l.conf("pve1", "wg-lab"), "# phone\nPublicKey = "+phoneKey) {
		t.Errorf("pve1 lacks phone:\n%s", l.conf("pve1", "wg-lab"))
	}

	if _, err := l.session(withPhone(phoneKey, "pve1, nas, phone")).ExportNewKey(ctx, "lab", "phone", "not a key", taken); err == nil {
		t.Error("ExportNewKey took a key that isn't one")
	}
}

// rebuild reads the nodes, then takes the lock: a state file that another
// command saved in between is not replaced by what rebuild read before.
func TestRebuildAfterAnotherCommandChangedTheState(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(labNet, Options{})
	s := l.session(labNet)
	var stOther []byte
	duringRuns(s, 1, func() {
		l.apply(labNet, Options{Rotate: []string{"nas"}})
		_, stOther = l.files()
	})
	_, err := s.Rebuild(ctx, nil)
	if file := staleErr(t, err); file != state.FileName {
		t.Errorf("the error names %s", file)
	}
	if _, st := l.files(); !bytes.Equal(st, stOther) {
		t.Errorf("rebuild saved over the other command's state:\n%s\nwant:\n%s", st, stOther)
	}
}

// rebuild records each manual node's export after it has saved the rest.
// It keeps the lock until that is done: in between, the state file lacks
// those records, and a command that planned from it would ask for exports
// that aren't due, or save over what rebuild is about to add.
func TestRebuildKeepsTheLockForManualNodes(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	yaml := withPhone(phoneKey, "pve1, nas, phone, pi")
	l.apply(yaml, Options{})
	if _, err := l.session(yaml).Export(ctx, "lab", "phone", taken); err != nil {
		t.Fatal(err)
	}
	l.apply(yaml, Options{})
	os.Remove(filepath.Join(l.dir, state.FileName))

	s := l.session(yaml)
	// Rebuild runs one probe per reachable member, saves, and probes them
	// again for the manual node's record: the lock is free during the first
	// three commands and held during the rest.
	var mu sync.Mutex
	var held []bool
	inner := s.newRunner
	s.newRunner = func(n *config.Node) (runner.Runner, error) {
		r, err := inner(n)
		return hookRunner{r, func() {
			// One look at a time: the probes run at once, and a look
			// that holds the lock for a moment must not be taken for
			// rebuild's own hold by another.
			mu.Lock()
			defer mu.Unlock()
			unlock, err := state.Lock(l.dir)
			if err == nil {
				unlock()
			}
			held = append(held, err != nil)
		}}, err
	}
	if _, err := s.Rebuild(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if len(held) != 6 {
		t.Fatalf("rebuild ran %d commands on nodes, want 6: %v", len(held), held)
	}
	for i, h := range held {
		if want := i >= 3; h != want {
			t.Errorf("command %d on a node: lock held = %v, want %v (all: %v)", i+1, h, want, held)
			break
		}
	}
	if unlock, err := state.Lock(l.dir); err != nil {
		t.Errorf("rebuild left the lock held: %v", err)
	} else {
		unlock()
	}
}

// A session whose caller read the files itself (New) has nothing to
// compare with; it still takes the lock.
func TestSessionFromNewTakesTheLock(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	inv, err := config.Parse("wglink.yaml", []byte(labNet))
	if err != nil {
		t.Fatal(err)
	}
	s := New(l.dir, inv, state.New())
	s.newRunner = func(n *config.Node) (runner.Runner, error) { return l.fakes[n.Name].Runner(), nil }
	s.wgDir = func(name string) string { return l.fakes[name].Dir }
	p, err := s.Plan(ctx, Options{})
	if err != nil || len(p.Problems) > 0 {
		t.Fatalf("plan: %v %v", err, p)
	}
	unlock, err := state.Lock(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Apply(ctx, p, func(string, ...any) {}); err == nil || !strings.Contains(err.Error(), "another wglink is changing") {
		t.Errorf("apply with the lock taken: %v", err)
	}
	unlock()
	if err := s.Apply(ctx, p, func(string, ...any) {}); err != nil {
		t.Errorf("apply: %v", err)
	}
}

// beforeFirstWrite has fn called once, just before the session's first
// write of a config to any node.
func beforeFirstWrite(s *Session, fn func()) {
	var once sync.Once
	inner := s.newRunner
	s.newRunner = func(node *config.Node) (runner.Runner, error) {
		r, err := inner(node)
		if err != nil {
			return nil, err
		}
		return writeHook{r, func() { once.Do(fn) }}, nil
	}
}

type writeHook struct {
	runner.Runner
	before func()
}

func (h writeHook) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	if bytes.Contains(stdin, []byte("\nWG_CONFIG=")) {
		h.before()
	}
	return h.Runner.Run(ctx, argv, stdin)
}

// The lock beside wglink.yaml is one inventory's. Two inventories that
// manage one node each have their own, so nothing on the controller keeps
// their commands apart, and on the node their scripts share the names of
// the files they have on their way (Stage 2 sign-off, owner note B). The
// node's own lock does: while a script of one is in the middle of a change
// there, the other's stops at that node and changes nothing on it.
func TestTwoInventoriesOnOneNode(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	if !l.fakes["pve1"].HasFlock() {
		t.Skip("the fakes' userland on this machine has no flock")
	}
	other := l.otherInventory()
	const otherNet = base + "  backup: {members: [pve1, nas]}\n"
	a, pa := l.plan(labNet, Options{})
	b, pb := other.plan(otherNet, Options{})
	for _, f := range l.fakes {
		f.LockWait(0)
	}

	// A makes pve1's key and is held there, inside "wg genkey".
	hold := l.fakes["pve1"].Hold("wg-genkey")
	done := make(chan error, 1)
	go func() { done <- a.Apply(ctx, pa, func(string, ...any) {}) }()
	hold.Reached()

	err := b.Apply(ctx, pb, func(string, ...any) {})
	if err == nil || !strings.Contains(err.Error(), "pve1") || !strings.Contains(err.Error(), "another wglink run is changing files in") {
		t.Errorf("the other inventory's apply, while a script changes pve1: %v", err)
	}
	if entries, _ := os.ReadDir(l.fakes["pve1"].Dir); len(entries) != 1 || entries[0].Name() != "wg-lab.key.new" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("pve1 holds %v, want only the first apply's key on its way", names)
	}

	hold.Release()
	if err := <-done; err != nil {
		t.Fatalf("the apply that was first on pve1: %v", err)
	}
	// With pve1 free again the other inventory's apply goes through, and
	// each has its own interface there.
	other.apply(otherNet, Options{})
	if l.conf("pve1", "wg-lab") == "" || l.conf("pve1", "wg-backup") == "" {
		t.Errorf("pve1 should have both networks' configs")
	}
	if _, p := l.plan(labNet, Options{}); !p.Empty() {
		t.Errorf("the first inventory's plan after both applied:\n%s", render(p))
	}
}

// A config that appears on a node between the plan and the apply, here
// from another inventory with a network of the same name, is one the plan
// never saw. The plan would have refused to change it without --adopt
// (its state file doesn't record it). An apply made from the older plan
// must not replace it either: before, it did, without a word. Nor may the
// apply leave a record of the member behind, which it makes before it
// writes: by that record the next plan would take the config for this
// inventory's own.
func TestApplyAfterAConfigAppearedOnANode(t *testing.T) {
	const atKey = "pve1 has a key for wg-lab that wasn't there when wglink planned to create wg-lab"
	const theirNet = base + "  lab: {subnet: 10.77.0.0/24, members: [pve1]}\n"
	for _, c := range []struct {
		name string
		opts Options
		// When the other inventory sets its network up: before the apply
		// starts, or just before it writes its first config.
		midway bool
		// Where the apply stops: at pve1's key, which the other
		// inventory made after the plan (Stage 3 sign-off, change 1), or
		// at its config, when the apply made the key itself.
		want string
	}{
		{"before the apply", Options{}, false, atKey},
		{"before the apply, with --adopt", Options{Adopt: true}, false, atKey},
		// The apply has made a key on each node by then, and recorded it.
		{"between the apply's keys and its configs", Options{}, true, "is on this node now and wasn't when wglink planned to create wg-lab"},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas")
			other := l.otherInventory()
			var theirs string
			setUp := func() {
				// The other inventory sets up its own "lab" on pve1 alone.
				other.apply(theirNet, Options{})
				theirs = l.conf("pve1", "wg-lab")
			}
			a := l.session(labNet)
			if c.midway {
				beforeFirstWrite(a, func() {
					if _, err := os.Stat(filepath.Join(l.fakes["pve1"].Dir, "wg-lab.key")); err != nil {
						t.Errorf("the apply hadn't made pve1's key yet: %v", err)
					}
					setUp()
				})
			}
			pa, err := a.Plan(ctx, c.opts)
			if err != nil || len(pa.Problems) > 0 || members(pa, "lab")["pve1"].Action != Create {
				t.Fatalf("plan: %v, %v\n%s", err, pa.Problems, render(pa))
			}
			if !c.midway {
				setUp()
			}
			err = a.Apply(ctx, pa, func(string, ...any) {})
			if !strings.Contains(theirs, "10.77.0.") {
				t.Fatalf("the other inventory's config:\n%s", theirs)
			}
			var stale *node.StaleError
			if !errors.As(err, &stale) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("apply after a config appeared on pve1: %v", err)
			}
			if now := l.conf("pve1", "wg-lab"); now != theirs {
				t.Errorf("apply replaced a config its plan never saw:\n%s", now)
			}
			// The state file doesn't claim it, so a new plan says what it
			// is, and that it takes --adopt.
			s, p := l.plan(labNet, Options{})
			if sn := s.State.Networks["lab"]; sn != nil && sn.Members["pve1"] != nil {
				t.Errorf("the state file records pve1 as a member: %+v", sn.Members["pve1"])
			}
			if !said(p.Problems, "pve1", "this inventory's state file doesn't record it") {
				t.Errorf("the plan after: %v\n%s", p.Problems, render(p))
			}
		})
	}
}

// Stage 3 sign-off, change 1. Two inventories each have a network "lab"
// with interface wg-lab on pve1, and neither has set it up. This one plans
// (no key on pve1), and then the other sets its "lab" up there. This
// apply asks pve1 for a key, as its plan found none: before, key.sh kept
// the other inventory's key and printed it, and the apply recorded pve1
// with it and saved the state file. With nas out of reach the apply then
// stopped before pve1's write, which would have refused, and kept the
// record; by it the next plan took the other inventory's wg-lab for this
// one's own and changed it live, without --adopt. Now the apply stops at
// pve1's key, a key the node didn't make for it, before anything records
// pve1.
func TestAKeyThatCameAfterThePlan(t *testing.T) {
	const theirNet = base + "  lab: {subnet: 10.77.0.0/24, members: [pve1]}\n"
	l := newLab(t, "pve1", "nas")
	other := l.otherInventory()
	a, pa := l.plan(labNet, Options{})
	if mp := members(pa, "lab")["pve1"]; len(pa.Problems) > 0 || mp.Action != Create || !mp.NewKey {
		t.Fatalf("plan: %v\n%s", pa.Problems, render(pa))
	}
	other.apply(theirNet, Options{})
	theirKey := other.session(theirNet).State.Networks["lab"].Members["pve1"].PubKey
	theirs := snapshot(t, l, "pve1")
	l.fakes["nas"].Fail("ssh: connect to host nas port 22: Connection refused")

	err := a.Apply(ctx, pa, func(string, ...any) {})
	var stale *node.StaleError
	if !errors.As(err, &stale) || !strings.Contains(err.Error(), "pve1 has a key for wg-lab that wasn't there when wglink planned to create wg-lab") {
		t.Errorf("apply after another inventory made pve1's key: %v", err)
	}
	if _, st := l.files(); bytes.Contains(st, []byte(theirKey)) {
		t.Errorf("this inventory's state file has the other inventory's key for pve1:\n%s", st)
	}
	if now := snapshot(t, l, "pve1"); now != theirs {
		t.Errorf("pve1 changed:\nbefore %s\nafter  %s", theirs, now)
	}

	// nas is back. The next plan doesn't take the other inventory's
	// wg-lab for this one's: it says what it may be, and apply, which
	// carries out only a plan without problems, leaves it alone.
	if err := os.Remove(filepath.Join(l.fakes["nas"].Stub, "unreachable")); err != nil {
		t.Fatal(err)
	}
	s, p := l.plan(labNet, Options{})
	if sn := s.State.Networks["lab"]; sn != nil && sn.Members["pve1"] != nil {
		t.Errorf("the state file records pve1 as a member: %+v", sn.Members["pve1"])
	}
	if !said(p.Problems, "pve1", "this inventory's state file doesn't record it") {
		t.Errorf("the next plan:\n%s", render(p))
	}
	if err := s.Apply(ctx, p, func(string, ...any) {}); err == nil {
		t.Errorf("the next apply went ahead")
	}
	if now := snapshot(t, l, "pve1"); now != theirs {
		t.Errorf("pve1 changed after the next apply:\nbefore %s\nafter  %s", theirs, now)
	}
}

// The other side of TestAKeyThatCameAfterThePlan: an apply of this
// inventory cut off after it made pve1's key, here at nas, which can't be
// reached, is run again. Its plan finds the key it made and doesn't ask
// for one, so the run that follows completes.
func TestARerunAfterTheKeysIsNotStopped(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	a, pa := l.plan(labNet, Options{})
	l.fakes["nas"].Fail("ssh: connect to host nas port 22: Connection refused")
	if err := a.Apply(ctx, pa, func(string, ...any) {}); err == nil || !strings.Contains(err.Error(), "creating a key on nas") {
		t.Fatalf("apply with nas out of reach: %v", err)
	}
	if sm := l.session(labNet).State.Networks["lab"].Members["pve1"]; sm == nil || sm.PubKey == "" {
		t.Fatalf("pve1's record after the cut: %+v", sm)
	}
	if err := os.Remove(filepath.Join(l.fakes["nas"].Stub, "unreachable")); err != nil {
		t.Fatal(err)
	}
	_, p := l.plan(labNet, Options{})
	if mp := members(p, "lab")["pve1"]; mp.NewKey {
		t.Errorf("the plan after the cut makes pve1 a new key\n%s", render(p))
	}
	l.apply(labNet, Options{})
	if _, p := l.plan(labNet, Options{}); !p.Empty() {
		t.Errorf("the plan after the second apply:\n%s", render(p))
	}
}

// Only the record an apply made itself goes when a node refuses a write
// as not planned for. A member the state file had before keeps its record:
// its interface is this inventory's whatever was done to its config.
func TestARefusedWriteKeepsAnEarlierRecord(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(labNet, Options{})
	before := l.session(labNet).State.Networks["lab"].Members["pve1"]
	if before == nil || before.PubKey == "" {
		t.Fatalf("pve1's record after the first apply: %+v", before)
	}

	// Adding pi gives pve1 a new peer, which loads live.
	a, pa := l.plan(threeNet, Options{})
	if got := members(pa, "lab")["pve1"].Action; got != Live {
		t.Fatalf("pve1's action = %v, want a live change\n%s", got, render(pa))
	}
	// Someone edits pve1's config before the apply.
	path := filepath.Join(l.fakes["pve1"].Dir, "wg-lab.conf")
	conf, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(conf, "# a note\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	err := a.Apply(ctx, pa, func(string, ...any) {})
	if err == nil || !strings.Contains(err.Error(), "changed on this node after wglink planned this change") {
		t.Fatalf("apply over an edited config: %v", err)
	}
	after := l.session(threeNet).State.Networks["lab"].Members["pve1"]
	if after == nil || after.PubKey != before.PubKey || after.IP != before.IP {
		t.Errorf("pve1's record after the refused write: %+v, want it as before: %+v", after, before)
	}
}
