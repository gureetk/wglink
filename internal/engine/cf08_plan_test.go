package engine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/state"
)

// CF-08, the parts with their own API: a rebuild is planned, then saved
// (PlanRebuild, SaveRebuild), so a caller can ask in between; the state
// file it replaces is kept under a dated name; and a state file that can't
// be read doesn't stop it (OpenForRebuild). cf08_test.go has what rebuild
// decides.

// rebuildSession is session for "state rebuild": a state file that can't
// be read doesn't stop it. Its clock stands still.
func (l *lab) rebuildSession(yaml string) *Session {
	l.t.Helper()
	if err := os.WriteFile(filepath.Join(l.dir, config.FileName), []byte(yaml), 0o644); err != nil {
		l.t.Fatal(err)
	}
	s, err := OpenForRebuild(l.dir)
	if err != nil {
		l.t.Fatal(err)
	}
	s.newRunner = func(n *config.Node) (runner.Runner, error) { return l.fakes[n.Name].Runner(), nil }
	s.wgDir = func(name string) string { return l.fakes[name].Dir }
	s.fresh = l.fresh
	// 13:30:12 UTC, given in another zone: backups are named in UTC.
	s.clock = func() time.Time { return time.Date(2026, 12, 5, 14, 30, 12, 0, time.FixedZone("", 3600)) }
	return s
}

const firstBackup, secondBackup = state.FileName + ".20261205T133012Z.bak", state.FileName + ".20261205T133012Z.2.bak"

// backups lists the copies of the state file in the lab's directory.
func (l *lab) backups() []string {
	l.t.Helper()
	names, err := filepath.Glob(filepath.Join(l.dir, state.FileName+".*"))
	if err != nil {
		l.t.Fatal(err)
	}
	var out []string
	for _, n := range names {
		if strings.HasSuffix(n, ".bak") {
			out = append(out, filepath.Base(n))
		}
	}
	slices.Sort(out)
	return out
}

// TestPlanRebuildSavesNothing: PlanRebuild reads the nodes and reports;
// it writes nothing and takes no lock. It reports the nodes it couldn't
// reach, with the reason, and that a caller should ask before saving.
func TestPlanRebuildSavesNothing(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(lab3, Options{})
	path := filepath.Join(l.dir, state.FileName)
	os.Remove(path)

	s := l.rebuildSession(lab3)
	rp, err := s.PlanRebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rp.NeedsAnswer() || len(rp.Unreachable) != 0 || rp.Unreadable != nil {
		t.Errorf("with every node reachable and no state file: NeedsAnswer %v, unreachable %v, unreadable %v", rp.NeedsAnswer(), rp.Unreachable, rp.Unreadable)
	}
	if r := rp.Networks[0]; r.Read != 3 || r.Kept || len(r.Unreachable) != 0 || !r.Subnet.IsValid() {
		t.Errorf("lab = %+v", r)
	}
	if _, err := os.Stat(path); err == nil || len(l.backups()) != 0 {
		t.Fatalf("PlanRebuild wrote a state file or a copy (%v)", l.backups())
	}
	if len(s.State.Networks) != 0 {
		t.Errorf("PlanRebuild changed the session's state: %v", s.State.Networks)
	}
	if _, err := s.SaveRebuild(ctx, rp); err != nil {
		t.Fatal(err)
	}
	saved, _ := os.ReadFile(path)

	l.fakes["pi"].Fail(noRoute)
	l.fakes["nas"].Fail(noRoute)
	rp, err = l.rebuildSession(lab3).PlanRebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !rp.NeedsAnswer() || len(rp.Unreachable) != 2 || rp.Unreachable[0].Node != "nas" || rp.Unreachable[1].Node != "pi" ||
		!strings.Contains(rp.Unreachable[0].Err.Error(), "No route to host") {
		t.Errorf("unreachable = %+v, NeedsAnswer %v", rp.Unreachable, rp.NeedsAnswer())
	}
	if r := rp.Networks[0]; r.Read != 1 || r.Kept || !slices.Equal(r.Unreachable, []string{"nas", "pi"}) {
		t.Errorf("lab: read %d, kept %v, unreachable %v", r.Read, r.Kept, r.Unreachable)
	}
	if now, _ := os.ReadFile(path); string(now) != string(saved) || len(l.backups()) != 0 {
		t.Errorf("PlanRebuild changed the state file or kept a copy (%v)", l.backups())
	}

	// No member read: the network's record stays, and the report says so.
	l.fakes["pve1"].Fail(noRoute)
	rp, err = l.rebuildSession(lab3).PlanRebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := rp.Networks[0]; r.Read != 0 || !r.Kept || r.Subnet.String() != "10.99.0.0/24" || r.Port != 51820 {
		t.Errorf("lab = %+v", r)
	}
}

// TestRebuildKeepsTheOldFileUnderADatedName: the state file rebuild
// replaces is kept beside it under a name with the time in it, and no
// rebuild writes over an earlier one's copy. Before, each rebuild wrote
// the file it found over wglink.state.json.bak, before it took the lock.
func TestRebuildKeepsTheOldFileUnderADatedName(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	path := filepath.Join(l.dir, state.FileName)
	applied, _ := os.ReadFile(path)
	rebuild := func() string {
		t.Helper()
		s := l.rebuildSession(labNet)
		rp, err := s.PlanRebuild(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		name, err := s.SaveRebuild(ctx, rp)
		if err != nil {
			t.Fatal(err)
		}
		if now, _ := os.ReadFile(path); string(now) != string(applied) {
			t.Fatalf("rebuild saved:\n%s\nwant what apply recorded:\n%s", now, applied)
		}
		return name
	}

	// The file already says what rebuild found, or there is none: nothing
	// to keep.
	if name := rebuild(); name != "" || len(l.backups()) != 0 {
		t.Fatalf("a rebuild that changed nothing kept %q (%v)", name, l.backups())
	}
	os.Remove(path)
	if name := rebuild(); name != "" || len(l.backups()) != 0 {
		t.Fatalf("a rebuild without a state file kept %q (%v)", name, l.backups())
	}

	const stale1, stale2 = `{"version": 1, "networks": {}}`, `{"version": 1,  "networks": {}}`
	os.WriteFile(path, []byte(stale1), 0o600)
	// A state file only its owner can read: so is the copy.
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if name := rebuild(); name != firstBackup {
		t.Fatalf("the copy is named %q, want %q", name, firstBackup)
	}
	if fi, err := os.Stat(filepath.Join(l.dir, firstBackup)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the copy of a 0600 state file: %v, %v", fi.Mode(), err)
	}
	os.Chmod(path, 0o644)
	// In the same second: another name, and the first copy stays.
	os.WriteFile(path, []byte(stale2), 0o644)
	if name := rebuild(); name != secondBackup {
		t.Fatalf("the second copy is named %q, want %q", name, secondBackup)
	}
	if got := l.backups(); !slices.Equal(got, []string{secondBackup, firstBackup}) {
		t.Fatalf("copies: %v", got)
	}
	for name, want := range map[string]string{firstBackup: stale1, secondBackup: stale2} {
		if got, _ := os.ReadFile(filepath.Join(l.dir, name)); string(got) != want {
			t.Errorf("%s holds %q, want %q", name, got, want)
		}
	}
	if _, err := os.Stat(path + ".bak"); err == nil {
		t.Error("rebuild still writes wglink.state.json.bak")
	}
}

// TestRebuildBacksUpUnderTheLock: the copy is made once rebuild holds the
// lock and knows the state file is still the one it planned from, so a
// rebuild that saves nothing keeps nothing, and the copy is the file that
// was replaced.
func TestRebuildBacksUpUnderTheLock(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	path := filepath.Join(l.dir, state.FileName)
	const stale = `{"version": 1, "networks": {}}`
	os.WriteFile(path, []byte(stale), 0o644)

	s := l.rebuildSession(labNet)
	rp, err := s.PlanRebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Another command has the lock.
	unlock, err := state.Lock(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	if name, err := s.SaveRebuild(ctx, rp); err == nil || name != "" || len(l.backups()) != 0 {
		t.Errorf("rebuild while another command runs: %v, kept %q (%v)", err, name, l.backups())
	}
	unlock()
	// And it has saved since.
	const other = `{"version": 1, "networks": {"other": {"members": {}}}}`
	os.WriteFile(path, []byte(other), 0o644)
	name, err := s.SaveRebuild(ctx, rp)
	var changed *ChangedError
	if !errors.As(err, &changed) || changed.File != state.FileName || name != "" || len(l.backups()) != 0 {
		t.Errorf("rebuild after another command saved: %v, kept %q (%v)", err, name, l.backups())
	}
	if now, _ := os.ReadFile(path); string(now) != other {
		t.Errorf("rebuild saved over the other command's state:\n%s", now)
	}

	// A copy that can't be made stops the rebuild before it saves.
	for n := 1; n <= 1000; n++ {
		name := firstBackup
		if n > 1 {
			name = fmt.Sprintf("%s.%d.bak", strings.TrimSuffix(firstBackup, ".bak"), n)
		}
		if err := os.WriteFile(filepath.Join(l.dir, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s = l.rebuildSession(labNet)
	if rp, err = s.PlanRebuild(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if name, err := s.SaveRebuild(ctx, rp); err == nil || name != "" || !strings.Contains(err.Error(), "couldn't keep a copy of wglink.state.json, so rebuild saved nothing: too many backups") {
		t.Errorf("rebuild that couldn't keep a copy: %v, %q", err, name)
	}
	if now, _ := os.ReadFile(path); string(now) != other {
		t.Errorf("rebuild saved though it couldn't keep a copy:\n%s", now)
	}
}

// TestRebuildWithoutAReadableStateFile: a state file that is damaged, has
// another version or holds a value wglink never records stops every other
// command. Rebuild starts from an empty state, reports why, and keeps the
// file under another name when it saves. Before, it stopped like the
// others, and the way out was to move the file aside by hand.
func TestRebuildWithoutAReadableStateFile(t *testing.T) {
	for _, c := range []struct{ name, content, want string }{
		{"cut off", `{"version": 1, "networks": {"lab": {"subnet": "10.9`, "unexpected EOF"},
		{"empty", ``, "EOF"},
		{"not JSON", "\x00\x01 not a state file\n", "invalid character"},
		{"a later version", `{"version": 2, "networks": {}}`, "unsupported version 2"},
		{"a field wglink doesn't know", `{"version": 1, "networks": {}, "peers": []}`, `unknown field "peers"`},
		{"a value wglink never records", `{"version": 1, "networks": {"lab": {"subnet": "10.99.0.0/24", "members": {"pve1": null}}}}`, "network lab, member pve1: null"},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas")
			l.apply(labNet, Options{})
			path := filepath.Join(l.dir, state.FileName)
			applied, _ := os.ReadFile(path)
			if err := os.WriteFile(path, []byte(c.content), 0o644); err != nil {
				t.Fatal(err)
			}

			// Every other command stops, and says what to do.
			if _, err := Open(l.dir); err == nil || !strings.Contains(err.Error(), c.want) ||
				!strings.Contains(err.Error(), `; correct it, or run "wglink state rebuild", which keeps the file under another name and puts a new one together from the nodes`) {
				t.Errorf("Open: %v", err)
			}

			s := l.rebuildSession(labNet)
			// Some networks only: the others' records can't be kept.
			if _, err := s.PlanRebuild(ctx, []string{"lab"}); err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), `run "wglink state rebuild" without --net`) {
				t.Errorf("PlanRebuild of one network: %v", err)
			}
			rp, err := s.PlanRebuild(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if rp.Unreadable == nil || !strings.Contains(rp.Unreadable.Error(), c.want) || !strings.Contains(rp.Unreadable.Error(), path) || !rp.NeedsAnswer() {
				t.Errorf("unreadable = %v, NeedsAnswer %v", rp.Unreadable, rp.NeedsAnswer())
			}
			if strings.Contains(rp.Unreadable.Error(), "state rebuild") {
				t.Errorf("rebuild's own report tells to run rebuild: %v", rp.Unreadable)
			}
			if now, _ := os.ReadFile(path); string(now) != c.content || len(l.backups()) != 0 {
				t.Fatalf("PlanRebuild changed the state file or kept a copy (%v)", l.backups())
			}
			name, err := s.SaveRebuild(ctx, rp)
			if err != nil || name != firstBackup {
				t.Fatalf("SaveRebuild: %q, %v", name, err)
			}
			if kept, err := os.ReadFile(filepath.Join(l.dir, name)); err != nil || string(kept) != c.content {
				t.Errorf("the copy holds %q (%v), want the unreadable file", kept, err)
			}
			if now, _ := os.ReadFile(path); string(now) != string(applied) {
				t.Errorf("rebuild saved:\n%s\nwant what apply recorded:\n%s", now, applied)
			}
			if _, p := l.plan(labNet, Options{}); !p.Empty() {
				t.Errorf("plan after rebuild:\n%s", render(p))
			}
		})
	}

	// The unreadable file is compared like any other: if it isn't the one
	// rebuild started from, rebuild saves nothing.
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	path := filepath.Join(l.dir, state.FileName)
	os.WriteFile(path, []byte("{"), 0o644)
	s := l.rebuildSession(labNet)
	rp, err := s.PlanRebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, []byte("{{"), 0o644)
	var changed *ChangedError
	if name, err := s.SaveRebuild(ctx, rp); !errors.As(err, &changed) || name != "" || len(l.backups()) != 0 {
		t.Errorf("rebuild after the unreadable file changed: %v, kept %q (%v)", err, name, l.backups())
	}
	if now, _ := os.ReadFile(path); string(now) != "{{" {
		t.Errorf("rebuild saved:\n%s", now)
	}
}

// TestRebuildKeepsAManualNodesRecord: a manual node's record, with the
// hashes of the preshared keys its last export gave it, stays as the state
// file has it. Before, each rebuild made the record anew and recorded an
// export that hadn't happened.
func TestRebuildKeepsAManualNodesRecord(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	yaml := strings.Replace(withPhone(phoneKey, "pve1, nas, phone"), "lab: {", "lab: {psk: true, ", 1)
	l.apply(yaml, Options{})
	if _, err := l.session(yaml).Export(ctx, "lab", "phone", taken); err != nil {
		t.Fatal(err)
	}
	l.apply(yaml, Options{})
	path := filepath.Join(l.dir, state.FileName)
	before, _ := os.ReadFile(path)

	s := l.rebuildSession(yaml)
	rp, err := s.PlanRebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if phone := rebuilt(t, rp.Networks[0], "phone"); phone.From != "the state file (manual node)" || len(rp.manual) != 0 {
		t.Errorf("phone = %+v, to record anew: %v", phone, rp.manual)
	}
	if name, err := s.SaveRebuild(ctx, rp); err != nil || name != "" {
		t.Errorf("SaveRebuild: %q, %v", name, err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Errorf("rebuild changed the state file:\n%s\nwas:\n%s", after, before)
	}
}
