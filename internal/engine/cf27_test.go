package engine

import (
	"strings"
	"testing"
)

// Tests for CF-27: defaults that failed open in plan.

// TestPSKWithoutSha256sum: nodes report their preshared keys only as
// SHA-256 hashes, and a node without sha256sum reported none, which plan
// read as "no key": every apply made new keys for its pairs, and a manual
// peer's key looked changed. In a network with preshared keys, a member
// without sha256sum is a plan problem; outside --node it is a warning.
func TestPSKWithoutSha256sum(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(pskNet, Options{})
	nasPve1 := l.psk("nas", "pve1")
	l.fakes["nas"].Hide("sha256sum")

	_, p := l.plan(pskNet, Options{})
	const want = "nas: sha256sum is not installed"
	if !strings.Contains(strings.Join(p.Problems, "\n"), want) {
		t.Errorf("problems %q, want %q", p.Problems, want)
	}
	// Its peers keep their keys: before, they got new ones.
	for _, name := range []string{"pve1", "pi"} {
		if m := members(p, "lab")[name]; m.Action != Keep {
			t.Errorf("%s: %v, %s", name, m.Action, reasons(m))
		}
	}
	// Apply refuses; before, each apply gave nas new keys.
	s, p := l.plan(pskNet, Options{})
	if err := s.Apply(ctx, p, func(string, ...any) {}); err == nil {
		t.Error("apply went ahead")
	}
	if l.psk("nas", "pve1") != nasPve1 {
		t.Error("nas got a new preshared key")
	}

	// Outside --node, it is a warning: nothing changes on nas.
	_, p = l.plan(pskNet, Options{Nodes: []string{"pve1"}})
	if strings.Contains(strings.Join(p.Problems, "\n"), want) || !strings.Contains(strings.Join(p.Warnings, "\n"), want) {
		t.Errorf("with --node pve1: problems %q, warnings %q", p.Problems, p.Warnings)
	}
	if m := members(p, "lab"); m["pve1"].Action != Keep || strings.Contains(strings.Join(p.Warnings, "\n"), "different preshared keys") {
		t.Errorf("with --node pve1:\n%s", render(p))
	}

	// Without preshared keys sha256sum isn't needed.
	if _, p := l.plan(base+"  lab: {members: [pve1, nas, pi]}\n", Options{}); strings.Contains(strings.Join(append(p.Problems, p.Warnings...), "\n"), "sha256sum") {
		t.Errorf("a network without preshared keys: problems %q, warnings %q", p.Problems, p.Warnings)
	}
}

// TestPSKWithoutSha256sumTurnedOn: when a network turns preshared keys on
// while a member outside --node has no sha256sum, the members applied get
// keys with each other, and none with that member, which has no key file
// to share. A guard for the case that keeps keys with such a member: it
// must not make a config refer to a key file that isn't there.
func TestPSKWithoutSha256sumTurnedOn(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(base+"  lab: {members: [pve1, nas, pi]}\n", Options{})
	l.fakes["nas"].Hide("sha256sum")
	l.apply(pskNet, Options{Nodes: []string{"pve1", "pi"}})
	if k := l.psk("pve1", "pi"); k == "" || k != l.psk("pi", "pve1") {
		t.Errorf("pve1 and pi share no preshared key: %q, %q", k, l.psk("pi", "pve1"))
	}
	for _, name := range []string{"pve1", "pi"} {
		if k := l.psk(name, "nas"); k != "" {
			t.Errorf("%s has a preshared key for nas", name)
		}
	}
}

// TestPSKWithoutSha256sumManualPeer: a manual node's peers are compared
// with the hashes its last export gave it. A peer without sha256sum made it
// look changed, so plan asked for an export on every run.
func TestPSKWithoutSha256sumManualPeer(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	yaml := strings.Replace(withPhone(phoneKey, "pve1, nas, phone"), "lab: {", "lab: {psk: true, ", 1)
	l.apply(yaml, Options{})
	if _, err := l.session(yaml).Export(ctx, "lab", "phone", taken); err != nil {
		t.Fatal(err)
	}
	l.apply(yaml, Options{})
	l.fakes["nas"].Hide("sha256sum")
	_, p := l.plan(yaml, Options{Nodes: []string{"pve1", "phone"}})
	if m := members(p, "lab"); p.Exports() != 0 || m["pve1"].Action != Keep || len(p.Problems) > 0 {
		t.Errorf("plan:\n%s", render(p))
	}
	if !strings.Contains(strings.Join(p.Warnings, "\n"), "nas: sha256sum is not installed") {
		t.Errorf("warnings %q", p.Warnings)
	}
}

// TestPlanUnknownUID: plan requires root on every member it changes. A
// node whose id printed no number used to count as root.
func TestPlanUnknownUID(t *testing.T) {
	for _, c := range []struct{ name, uid, want string }{
		{"no number", "", "pve1: couldn't tell which user wglink runs as there"},
		{"not a number", "root\n", "pve1: couldn't tell which user wglink runs as there"},
		{"a user", "1000\n", "pve1: wglink needs root there"},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas")
			l.fakes["pve1"].WriteStub("uid", c.uid)
			_, p := l.plan(labNet, Options{})
			if !strings.Contains(strings.Join(p.Problems, "\n"), c.want) {
				t.Errorf("problems %q, want %q", p.Problems, c.want)
			}
		})
	}
}
