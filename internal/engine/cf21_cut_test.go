package engine

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/state"
)

// The Stage 3 exit criterion: an apply interrupted at any step can be run
// again to the same end state (CF-21, and RA-8 below). See cf21_test.go
// for cut, which breaks a call to a node before it gets there or after
// the node has done it.

// endState is what an apply leaves behind: the state file, and on each
// node the files in its config directory with their keys left out, which
// interfaces are up, and its units and timers. Copies of replaced configs
// (.prev) are left out: a run that is repeated replaces a config with
// itself, so its copy differs while nothing that runs does.
func (l *lab) endState() string {
	l.t.Helper()
	var b strings.Builder
	st, err := os.ReadFile(filepath.Join(l.dir, state.FileName))
	if err != nil {
		l.t.Fatal(err)
	}
	b.Write(st)
	for _, name := range slices.Sorted(maps.Keys(l.fakes)) {
		f := l.fakes[name]
		fmt.Fprintf(&b, "\n== %s\n", name)
		entries, _ := os.ReadDir(f.Dir)
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".prev") {
				continue
			}
			fmt.Fprintf(&b, "- %s\n", e.Name())
			if strings.HasSuffix(e.Name(), ".conf") {
				b.WriteString(l.shown(name, e.Name()))
			}
		}
		for _, d := range []string{"up", "active", "enabled", "timers"} {
			entries, _ := os.ReadDir(filepath.Join(f.Stub, d))
			var names []string
			for _, e := range entries {
				names = append(names, e.Name())
			}
			fmt.Fprintf(&b, "%s: %s\n", d, strings.Join(names, " "))
		}
	}
	return b.String()
}

const (
	// Three networks on three nodes; pve1 confirms its changes over a new
	// connection and has a timer, nas has systemd and no timer, pi has
	// neither.
	cutFirst = base + `  lab: {psk: true, members: [pve1, nas]}
  old: {members: [pve1, nas]}
  web: {members: [pve1, nas, pi]}
`
	// old goes, nas leaves web, pi joins lab, whose peers change live.
	cutThen = base + `  lab: {psk: true, keepalive: 25, members: [pve1, nas, pi]}
  web: {members: [pve1, pi]}
`
)

// cutLab is a lab with cutFirst applied.
func cutLab(t *testing.T) *lab {
	l := newLab(t, "pve1", "nas", "pi")
	if log, err := l.rerun(cutFirst); err != nil {
		t.Fatalf("first apply: %v\n%s", err, strings.Join(log, "\n"))
	}
	return l
}

func TestApplyCutOffAtEachStep(t *testing.T) {
	// The apply that isn't cut off: its end state, and its calls.
	ref := cutLab(t)
	c := &cut{}
	s := ref.cutSession(cutThen, c)
	p, err := s.Plan(ctx, Options{})
	if err != nil || len(p.Problems) > 0 {
		t.Fatalf("plan: %v\n%s", err, render(p))
	}
	c.armed = true
	if err := s.Apply(ctx, p, func(string, ...any) {}); err != nil {
		t.Fatal(err)
	}
	steps := slices.Clone(c.calls)
	want := ref.endState()
	if _, err := ref.rerun(cutThen); err != nil {
		t.Fatal(err)
	}
	if got := ref.endState(); got != want {
		t.Fatalf("an apply after one that wasn't cut off changed something:\n%s\nwas:\n%s", got, want)
	}
	for _, step := range []string{"nas remove wg-old", "pi key wg-lab", "pi psk wg-lab", "pve1 write wg-lab", "pve1 confirm wg-lab", "nas write wg-lab", "pi write wg-web"} {
		if !slices.Contains(steps, step) {
			t.Fatalf("the apply has no step %q: %v", step, steps)
		}
	}

	lastRemoval := 0
	for i, step := range steps {
		if strings.Contains(step, " remove ") {
			lastRemoval = i + 1
		}
	}
	for i, step := range steps {
		for _, lost := range []bool{false, true} {
			name := fmt.Sprintf("%02d %s, cut before it reaches the node", i+1, step)
			if lost {
				name = fmt.Sprintf("%02d %s, answer lost", i+1, step)
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				l := cutLab(t)
				c := &cut{at: i + 1, lost: lost}
				s := l.cutSession(cutThen, c)
				p, err := s.Plan(ctx, Options{})
				if err != nil || len(p.Problems) > 0 {
					t.Fatalf("plan: %v\n%s", err, render(p))
				}
				c.armed = true
				if err := s.Apply(ctx, p, func(string, ...any) {}); err == nil {
					t.Fatalf("the apply wasn't cut off: %v", c.calls)
				}
				if c.calls[i] != step {
					t.Fatalf("call %d is %q, not %q: %v", i+1, c.calls[i], step, c.calls)
				}
				// Once old's last member is forgotten, its network goes in
				// the same save, whatever happens after.
				if i+1 > lastRemoval && l.loadState().Networks["old"] != nil {
					t.Errorf("the state file still records old after its removals: %+v", l.loadState().Networks["old"])
				}
				log, err := l.rerun(cutThen)
				if err != nil {
					t.Fatalf("the next apply: %v\n%s", err, strings.Join(log, "\n"))
				}
				if got := l.endState(); got != want {
					t.Errorf("after the next apply:\n%s\nwant:\n%s\nits log:\n%s", got, want, strings.Join(log, "\n"))
				}
				if _, p := l.plan(cutThen, Options{}); !p.Empty() || len(p.Problems) > 0 || len(p.Removals) > 0 {
					t.Errorf("plan after the next apply:\n%s", render(p))
				}
			})
		}
	}
}

// TestAWriteThatStopsBeforeTheLoad is RA-8: on a node without a timer
// (pi has no systemd; nas isn't reached over SSH), a write that stops
// after the new config is in place and before it is loaded left the next
// plan saying "Everything is up to date", while the interface ran the
// earlier config. The state file still recorded the earlier config, so
// the next plan loads the one that is there.
func TestAWriteThatStopsBeforeTheLoad(t *testing.T) {
	three := base + "  lab: {members: [pve1, nas, pi]}\n"
	changed := base + "  lab: {members: [pve1, nas, pi], keepalive: 25}\n"
	for _, name := range []string{"nas", "pi"} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas", "pi")
			l.apply(three, Options{})
			applied := l.loadState().Networks["lab"].Members[name].Applied
			// wg syncconf refuses the new config, after write.sh put it in place.
			l.fakes[name].WriteStub("wg-refuses", "key")
			err := l.applyErr(changed, Options{})
			if err == nil || !strings.Contains(err.Error(), "writing wg-lab on "+name) {
				t.Fatalf("apply = %v", err)
			}
			if !strings.Contains(l.conf(name, "wg-lab"), "PersistentKeepalive = 25") || !l.fakes[name].Up("wg-lab") {
				t.Fatal("the new config should be in place, and the interface up")
			}
			if l.loadState().Networks["lab"].Members[name].Applied != applied {
				t.Fatal("the state file records a config that wasn't loaded")
			}
			os.Remove(filepath.Join(l.fakes[name].Stub, "wg-refuses"))

			_, p := l.plan(changed, Options{})
			m := members(p, "lab")[name]
			if m.Action != Restart || reasons(m) != "load the config that is there: the state file doesn't record it as loaded, as after an apply that stopped before loading it" || m.Drift {
				t.Fatalf("plan:\n%s", render(p))
			}
			before := l.fakes[name].Log()
			log, err := l.rerun(changed)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(log, name+": restarted wg-lab") {
				t.Errorf("log: %v", log)
			}
			load := map[string]string{"nas": "systemctl restart wg-quick@wg-lab.service", "pi": "wg-quick up wg-lab"}[name]
			if since := strings.TrimPrefix(l.fakes[name].Log(), before); !strings.Contains(since, load) {
				t.Errorf("%s didn't load wg-lab:\n%s", name, since)
			}
			if _, p := l.plan(changed, Options{}); !p.Empty() {
				t.Errorf("plan after:\n%s", render(p))
			}
		})
	}
}

// TestTakingOverIsNotAReload: a config the state file doesn't record for
// the member at all says nothing about what runs, and --adopt takes it
// over with a live write, as before. Only a recorded member whose config
// isn't the recorded one is restarted.
func TestTakingOverIsNotAReload(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	st := l.loadState()
	delete(st.Networks["lab"].Members, "nas")
	if err := st.Save(l.dir); err != nil {
		t.Fatal(err)
	}
	_, p := l.plan(labNet, Options{Adopt: true})
	if m := members(p, "lab")["nas"]; m.Action != Live || !strings.HasPrefix(reasons(m), "take over a config this inventory has no record of") {
		t.Errorf("plan:\n%s", render(p))
	}
}
