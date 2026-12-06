package engine

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A follow-up of CF-21 and CF-07: apply forgets a member only where its
// plan lists it, so a run that --node or --net narrows forgets nothing
// outside that scope. A former member of a network that the scope leaves
// out keeps its record in the state file, as planRemovals and planForgets
// have it, until a run that includes the node lists it and forgets it.
// Before, apply's own cleanup at the end of each network dropped the
// record of such a member when its node had no config for the network,
// or was a manual node, and the plan said nothing of it.

// recordedMembers lists the members the lab's state file records, as
// "network/node".
func (l *lab) recordedMembers() []string {
	l.t.Helper()
	var out []string
	for network, sn := range l.loadState().Networks {
		for name := range sn.Members {
			out = append(out, network+"/"+name)
		}
	}
	slices.Sort(out)
	return out
}

// forgetsIn lists the records a plan's removals drop from the state file,
// as "network/node": every removal's but a rename's, whose member stays,
// and one --prune found unrecorded.
func forgetsIn(p *Plan) []string {
	var out []string
	for _, r := range p.Removals {
		if !r.Renamed && !r.Unrecorded {
			out = append(out, r.Network+"/"+r.Node)
		}
	}
	slices.Sort(out)
	return out
}

// applyAsPlanned plans yaml with opts and applies it, and checks that the
// apply dropped from the state file exactly the records the plan lists.
func (l *lab) applyAsPlanned(yaml string, opts Options) *Plan {
	l.t.Helper()
	before := l.recordedMembers()
	s, p := l.plan(yaml, opts)
	if len(p.Problems) > 0 {
		l.t.Fatalf("problems: %v", p.Problems)
	}
	if err := s.Apply(ctx, p, func(string, ...any) {}); err != nil {
		l.t.Fatal(err)
	}
	after := l.recordedMembers()
	var dropped []string
	for _, m := range before {
		if !slices.Contains(after, m) {
			dropped = append(dropped, m)
		}
	}
	if want := forgetsIn(p); !slices.Equal(dropped, want) {
		l.t.Errorf("apply %s dropped %q from the state file; its plan lists %q:\n%s", scopeOf(opts), dropped, want, render(p))
	}
	return p
}

// scopeOf is how a run with opts is narrowed, as its command line says it.
func scopeOf(opts Options) string {
	var out []string
	for _, n := range opts.Nodes {
		out = append(out, "--node "+n)
	}
	for _, n := range opts.Networks {
		out = append(out, "--net "+n)
	}
	if len(out) == 0 {
		return "(no --node or --net)"
	}
	return strings.Join(out, " ")
}

// TestScopedApplyForgetsOnlyWhatThePlanShows: a member leaves lab, and a
// run that leaves it out of scope applies the rest. The scoped plan lists
// nothing for the member, its apply keeps the member's record, and a
// later run that includes the member lists it and forgets it.
func TestScopedApplyForgetsOnlyWhatThePlanShows(t *testing.T) {
	withPhone := strings.Replace(base, "nodes:\n", "nodes:\n  phone: {manual: {}, endpoint: none}\n", 1)
	phoneIn, phoneOut := withPhone+"  lab: {members: [pve1, nas, phone]}\n", withPhone+"  lab: {members: [pve1, nas]}\n"
	// pi stays in home, so a run with --net home asks pi about its
	// interfaces too.
	homeIn := labThree + "  home: {members: [pve1, pi]}\n"
	homeOut := labNet + "  home: {members: [pve1, pi], mtu: 1400}\n"
	gone := func(l *lab) {
		if err := os.Remove(filepath.Join(l.fakes["pi"].Dir, "wg-lab.conf")); err != nil {
			l.t.Fatal(err)
		}
	}
	const (
		piForget    = "- pi wg-lab   no longer a member of lab; its config is no longer on pi (forget only)"
		phoneForget = "- phone wg-lab   no longer a member of lab; phone is a manual node: delete its config for lab there by hand (forget only)"
	)
	pve1, pve1nas := Options{Nodes: []string{"pve1"}}, Options{Nodes: []string{"pve1", "nas"}}
	for _, tc := range []struct {
		name       string
		yaml, then string // before and after the member leaves lab
		leaver     string
		after      func(l *lab) // once the member left, before the scoped run
		scope      Options
		later      Options // a run that includes the member
		line       string  // what the later plan lists for the member
	}{
		// These dropped the record before.
		{"its config is gone", labThree, labNet, "pi", gone, pve1, Options{Nodes: []string{"pi"}}, piForget},
		{"a manual node", phoneIn, phoneOut, "phone", nil, pve1, Options{}, phoneForget},
		{"a manual node, then --node phone", phoneIn, phoneOut, "phone", nil, pve1nas, Options{Nodes: []string{"phone"}}, phoneForget},
		// These kept it before too.
		{"its config is there", labThree, labNet, "pi", nil, pve1, Options{}, "- pi wg-lab   no longer a member of lab\n"},
		{"unreachable", labThree, labNet, "pi", func(l *lab) { gone(l); l.fakes["pi"].Fail(noRoute) }, pve1, Options{}, piForget},
		{"outside --net", homeIn, homeOut, "pi", gone, Options{Networks: []string{"home"}}, Options{Networks: []string{"lab"}}, piForget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas", "pi")
			l.apply(tc.yaml, Options{})
			record := "lab/" + tc.leaver
			if !slices.Contains(l.recordedMembers(), record) {
				t.Fatalf("%s isn't recorded: %q", record, l.recordedMembers())
			}
			if tc.after != nil {
				tc.after(l)
			}

			p := l.applyAsPlanned(tc.then, tc.scope)
			if out := render(p); strings.Contains(out, "- "+tc.leaver+" ") {
				t.Errorf("the plan %s lists %s:\n%s", scopeOf(tc.scope), tc.leaver, out)
			}
			if !slices.Contains(l.recordedMembers(), record) {
				t.Errorf("apply %s forgot %s, which its plan doesn't list; the state file has %q", scopeOf(tc.scope), record, l.recordedMembers())
			}

			l.reachable("pi")
			p = l.applyAsPlanned(tc.then, tc.later)
			if out := render(p); !strings.Contains(out, tc.line) {
				t.Errorf("the plan %s doesn't list %q:\n%s", scopeOf(tc.later), tc.line, out)
			}
			if slices.Contains(l.recordedMembers(), record) {
				t.Errorf("apply %s kept %s: %q", scopeOf(tc.later), record, l.recordedMembers())
			}
		})
	}
}
