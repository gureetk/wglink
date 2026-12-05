package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CF-15: apply stores a new preshared key on one member of a pair, then the
// other. If it stops in between, or before either loads it, the members
// still share the key their configs have. A later apply that writes only
// one of them, because of --node or because the other isn't reached, must
// not load a key the other doesn't run: that parts them.

const cf15Net = base + "  lab: {psk: true, members: [pve1, nas]}\n"

// cf15MTU changes something for every member of lab, so that the one an
// apply writes is written whatever happens to its preshared keys.
const cf15MTU = base + "  lab: {psk: true, mtu: 1380, members: [pve1, nas]}\n"

// pskIn returns the preshared key member's config for lab has for peer, or
// "" if it has none.
func (l *lab) pskIn(member, peer string) string {
	conf := l.conf(member, "wg-lab")
	i := strings.Index(conf, "[Peer]\n# "+peer+"\n")
	if i < 0 {
		return ""
	}
	section := conf[i+len("[Peer]\n"):]
	if j := strings.Index(section, "\n[Peer]"); j >= 0 {
		section = section[:j]
	}
	for _, line := range strings.Split(section, "\n") {
		if k, ok := strings.CutPrefix(line, "PresharedKey = "); ok {
			return k
		}
	}
	return ""
}

// paired fails the test unless a's and b's configs have the same
// preshared key for each other, or both none.
func (l *lab) paired(a, b string) {
	l.t.Helper()
	if ka, kb := l.pskIn(a, b), l.pskIn(b, a); ka != kb {
		l.t.Errorf("%s's config has %q for %s, %s's has %q for %s", a, ka, b, b, kb, a)
	}
}

// cutApply applies yaml with the connection cut at the at'th node call,
// which must be the one named want.
func (l *lab) cutApply(yaml string, at int, want string) {
	l.t.Helper()
	c := &cut{at: at}
	s := l.cutSession(yaml, c)
	p, err := s.Plan(ctx, Options{})
	if err != nil || len(p.Problems) > 0 {
		l.t.Fatalf("plan: %v\n%s", err, render(p))
	}
	c.armed = true
	if err := s.Apply(ctx, p, func(string, ...any) {}); err == nil || len(c.calls) < at || c.calls[at-1] != want {
		l.t.Fatalf("apply = %v, calls %v", err, c.calls)
	}
}

// dropPSK deletes member's preshared key file for peer, so that the next
// apply of both makes them a new key.
func (l *lab) dropPSK(member, peer string) {
	l.t.Helper()
	if err := os.Remove(filepath.Join(l.fakes[member].Dir, "wg-lab.psk."+peer)); err != nil {
		l.t.Fatal(err)
	}
}

func TestScopedApplyAfterAKeyStoredOnOneSide(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(l *lab) // leaves nas with a key for pve1 that pve1 doesn't have
		then  string       // wglink.yaml for the apply that writes nas alone
		keeps string       // how the warning ends
	}{
		{"preshared keys turned on", func(l *lab) {
			l.apply(labNet, Options{})
			l.cutApply(cf15Net, 2, "pve1 psk wg-lab")
		}, cf15Net, "; nas runs without one until both are applied, as its config has none"},
		{"a new key for a pair", func(l *lab) {
			l.apply(cf15Net, Options{})
			l.dropPSK("nas", "pve1")
			l.cutApply(cf15Net, 2, "pve1 psk wg-lab")
		}, cf15MTU, "; nas keeps the one its config has until both are applied"},
	} {
		for _, how := range []string{"--node nas", "--node nas, pve1 unreachable"} {
			t.Run(tc.name+", "+how, func(t *testing.T) {
				l := newLab(t, "pve1", "nas")
				tc.setup(l)
				stored := l.psk("nas", "pve1")
				if stored == "" || stored == l.psk("pve1", "nas") || stored == l.pskIn("nas", "pve1") {
					t.Fatalf("nas should have a key for pve1 that neither config has: %q", stored)
				}
				opts := Options{Nodes: []string{"nas"}}
				if strings.HasSuffix(how, "unreachable") {
					// An unreachable node in scope is a problem; outside it,
					// apply goes on without it.
					l.fakes["pve1"].Fail("ssh: connect to host pve1: No route to host")
				}
				_, p := l.plan(tc.then, opts)
				if r := reasons(members(p, "lab")["nas"]); strings.Contains(r, "preshared") {
					t.Errorf("nas: %s", r)
				}
				if w := strings.Join(p.Warnings, "\n"); !strings.Contains(w, "nas doesn't load the preshared key it has stored for pve1") || !strings.Contains(w, tc.keeps) {
					t.Errorf("warnings:\n%s", strings.Join(p.Warnings, "\n"))
				}
				if !p.Empty() {
					l.apply(tc.then, opts)
				}
				l.paired("nas", "pve1")
				if l.psk("nas", "pve1") != stored {
					t.Error("nas lost the key it had stored for pve1")
				}

				// Once both are applied they share a key again.
				os.Remove(filepath.Join(l.fakes["pve1"].Stub, "unreachable"))
				l.apply(tc.then, Options{})
				l.paired("nas", "pve1")
				if l.pskIn("nas", "pve1") == "" {
					t.Error("nas and pve1 have no preshared key")
				}
				if _, p := l.plan(tc.then, Options{}); !p.Empty() {
					t.Errorf("plan after apply:\n%s", render(p))
				}
			})
		}
	}
}

// TestScopedApplyAfterAKeyStoredOnBoth: apply stored the new key on both
// and stopped before either config had it. One written alone keeps the key
// its config has, which is the one the other runs; an apply of both loads
// the stored one, without making another.
func TestScopedApplyAfterAKeyStoredOnBoth(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(cf15Net, Options{})
	l.dropPSK("nas", "pve1")
	l.cutApply(cf15Net, 3, "pve1 write wg-lab")
	stored := l.psk("nas", "pve1")
	if stored != l.psk("pve1", "nas") || stored == l.pskIn("nas", "pve1") || stored == l.pskIn("pve1", "nas") {
		t.Fatal("both should have the new key stored, and neither config")
	}
	l.apply(cf15MTU, Options{Nodes: []string{"nas"}})
	l.paired("nas", "pve1")

	l.apply(cf15MTU, Options{})
	l.paired("nas", "pve1")
	if l.pskIn("nas", "pve1") != stored {
		t.Errorf("an apply of both should load the key they have stored")
	}
}

// TestScopedApplyLoadsAKeyThePeerRuns is the other side of the rule: the
// peer's config has the stored key already, so loading it pairs them.
func TestScopedApplyLoadsAKeyThePeerRuns(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(cf15Net, Options{})
	l.dropPSK("nas", "pve1")
	// pve1 writes and confirms; the cut comes at nas's write.
	l.cutApply(cf15Net, 5, "nas write wg-lab")
	stored := l.psk("nas", "pve1")
	if l.pskIn("pve1", "nas") != stored || l.pskIn("nas", "pve1") == stored {
		t.Fatal("pve1's config should have the new key, and nas's not")
	}
	_, p := l.plan(cf15Net, Options{Nodes: []string{"nas"}})
	if m := members(p, "lab")["nas"]; m.Action != Live || reasons(m) != "load the preshared key for pve1" {
		t.Errorf("plan:\n%s", render(p))
	}
	l.apply(cf15Net, Options{Nodes: []string{"nas"}})
	l.paired("nas", "pve1")
	if l.pskIn("nas", "pve1") != stored {
		t.Error("nas didn't load the key pve1 runs")
	}
}

// TestScopedApplyWithTheKeyBothHave: the stored key is the one the config
// has already, so with the other member unreachable there is nothing to
// keep back and nothing to warn about.
func TestScopedApplyWithTheKeyBothHave(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(cf15Net, Options{})
	key := l.pskIn("nas", "pve1")
	l.fakes["pve1"].Fail("ssh: connect to host pve1: No route to host")
	_, p := l.plan(cf15MTU, Options{Nodes: []string{"nas"}})
	if w := strings.Join(p.Warnings, "\n"); strings.Contains(w, "preshared") {
		t.Errorf("warnings:\n%s", w)
	}
	l.apply(cf15MTU, Options{Nodes: []string{"nas"}})
	if l.pskIn("nas", "pve1") != key {
		t.Error("nas's key for pve1 changed")
	}
}

// TestScopedApplyAfterAKeyFileIsGone: nas's preshared key file for pve1 is
// gone (deleted by hand, or lost with the disk), and nas is applied alone.
// It keeps the key its config has, which pve1 runs too, instead of dropping
// it and parting the pair; the plan says the two have different keys when
// it can see pve1's; and an apply of both gives them one key again. The
// Stage 4 sign-off's change 1: CF-15's CHANGELOG entry claims this.
func TestScopedApplyAfterAKeyFileIsGone(t *testing.T) {
	for _, how := range []string{"pve1 reached", "pve1 unreachable"} {
		t.Run(how, func(t *testing.T) {
			l := newLab(t, "pve1", "nas")
			l.apply(cf15Net, Options{})
			had := l.pskIn("nas", "pve1")
			if had == "" || had != l.pskIn("pve1", "nas") {
				t.Fatal("nas and pve1 should share a preshared key after the first apply")
			}
			l.dropPSK("nas", "pve1")
			if how == "pve1 unreachable" {
				l.fakes["pve1"].Fail("ssh: connect to host pve1: No route to host")
			}
			opts := Options{Nodes: []string{"nas"}}
			_, p := l.plan(cf15MTU, opts)
			if m := members(p, "lab")["nas"]; m.Action == Keep || strings.Contains(reasons(m), "preshared") {
				t.Errorf("plan --node nas:\n%s", render(p))
			}
			differ := strings.Contains(strings.Join(p.Warnings, "\n"), "pve1 and nas have different preshared keys; apply both to replace them")
			if want := how == "pve1 reached"; differ != want {
				t.Errorf("warning that the two differ: %v, want %v; warnings:\n%s", differ, want, strings.Join(p.Warnings, "\n"))
			}
			l.apply(cf15MTU, opts)
			if got := l.pskIn("nas", "pve1"); got != had {
				t.Errorf("nas's config doesn't keep the preshared key it shares with pve1 (has it: %v)", got != "")
			}
			l.paired("nas", "pve1")

			// An apply of both gives them one key, and the plan is clean.
			os.Remove(filepath.Join(l.fakes["pve1"].Stub, "unreachable"))
			l.apply(cf15MTU, Options{})
			l.paired("nas", "pve1")
			if l.pskIn("nas", "pve1") == "" {
				t.Error("nas and pve1 have no preshared key")
			}
			if _, p := l.plan(cf15MTU, Options{}); !p.Empty() {
				t.Errorf("plan after apply:\n%s", render(p))
			}
		})
	}
}
