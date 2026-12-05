package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/runner"
)

// CF-21: a member whose interface is already gone from its node, as after
// a removal whose answer was lost, is forgotten in the state file. A call
// to a node can be cut off before it gets there, or after the node did
// what it was asked and before its answer got back; both must come out
// right on the next run.

const confirmScript = "# Confirms a change to WG_IFACE"

// cut stands between a session and its fake nodes during one apply, and
// breaks the connection at one of the calls the apply makes.
type cut struct {
	mu    sync.Mutex
	armed bool
	at    int  // the call that fails, counted from 1; 0 for none
	lost  bool // the node runs that call, and only its answer is lost
	calls []string
}

type cutRunner struct {
	c    *cut
	node string
	next runner.Runner
}

func (r cutRunner) String() string { return r.next.String() }

func (r cutRunner) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	r.c.mu.Lock()
	n := 0
	if r.c.armed {
		r.c.calls = append(r.c.calls, r.node+" "+scriptName(stdin))
		n = len(r.c.calls)
	}
	at, lost := r.c.at, r.c.lost
	r.c.mu.Unlock()
	if n == 0 || at == 0 || n < at {
		return r.next.Run(ctx, argv, stdin)
	}
	if n == at && lost {
		_, _ = r.next.Run(ctx, argv, stdin)
	}
	return nil, &runner.ExitError{Target: "ssh " + r.node, Code: 255, Stderr: "Connection to " + r.node + " closed by remote host. (injected)"}
}

// scriptName tells node scripts apart by their headers, for messages.
func scriptName(stdin []byte) string {
	for _, s := range []struct{ name, header string }{
		{"key", keyScript}, {"psk", pskScript}, {"write", writeScript}, {"remove", removeScript}, {"confirm", confirmScript},
	} {
		if strings.Contains(string(stdin), "\n"+s.header) {
			iface, _, _ := strings.Cut(string(stdin)[strings.Index(string(stdin), "\nWG_IFACE=")+len("\nWG_IFACE="):], "\n")
			return s.name + " " + strings.Trim(iface, "'")
		}
	}
	return "probe"
}

// cutSession is session, with every call to a node, and every new
// connection pve1's changes are confirmed over, going through c.
func (l *lab) cutSession(yaml string, c *cut) *Session {
	l.t.Helper()
	s := l.session(yaml)
	s.newRunner = func(n *config.Node) (runner.Runner, error) {
		return cutRunner{c, n.Name, l.fakes[n.Name].Runner()}, nil
	}
	s.fresh = func(name string) (runner.Runner, bool) {
		if name != "pve1" {
			return nil, false
		}
		return cutRunner{c, name, l.fakes[name].Runner()}, true
	}
	return s
}

// rerun is "wglink apply --yes": it plans, stops on problems, applies
// only if the plan changes something, and returns the log and the error.
func (l *lab) rerun(yaml string) ([]string, error) {
	l.t.Helper()
	s := l.cutSession(yaml, &cut{})
	p, err := s.Plan(ctx, Options{})
	if err != nil {
		return nil, err
	}
	if len(p.Problems) > 0 {
		return nil, fmt.Errorf("problems:\n%s", render(p))
	}
	if p.Empty() {
		return nil, nil
	}
	var log []string
	err = s.Apply(ctx, p, func(f string, a ...any) { log = append(log, fmt.Sprintf(f, a...)) })
	return log, err
}

// TestRemovalWhoseAnswerIsLost is CF-21's case: a node removed an
// interface, and the answer didn't get back. The next plan finds nothing
// of it on the node, and plans to forget it in the state file only.
func TestRemovalWhoseAnswerIsLost(t *testing.T) {
	for _, tc := range []struct {
		name, then, iface string
		reason, summary   string
	}{
		{"network deleted", base + "  lab: {members: [pve1, nas]}\n", "wg-old", "network removed from wglink.yaml",
			"0 to create, 0 to change live, 0 to restart, 1 to remove. 1 to forget in the state file only."},
		{"member left", base + "  lab: {members: [pve1, nas]}\n  old: {members: [pve1]}\n", "wg-old", "no longer a member of old",
			"0 to create, 1 to change live, 0 to restart, 0 to remove. 1 to forget in the state file only."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas")
			l.apply(base+"  lab: {members: [pve1, nas]}\n  old: {members: [pve1, nas]}\n", Options{})
			// The removal on nas is the first call; the node does it, and its
			// answer is lost.
			c := &cut{at: 1, lost: true}
			s := l.cutSession(tc.then, c)
			p, _ := s.Plan(ctx, Options{})
			c.armed = true
			if err := s.Apply(ctx, p, func(string, ...any) {}); err == nil || c.calls[0] != "nas remove "+tc.iface {
				t.Fatalf("apply = %v, calls %v", err, c.calls)
			}
			if exists(filepath.Join(l.fakes["nas"].Dir, tc.iface+".conf")) {
				t.Fatal("nas still has the config")
			}
			if l.loadState().Networks["old"].Members["nas"] == nil {
				t.Fatal("the state file should still record nas in old")
			}

			_, p = l.plan(tc.then, Options{})
			i := slices.IndexFunc(p.Removals, func(r *Removal) bool { return r.Node == "nas" })
			if i < 0 || !p.Removals[i].Forget || p.Removals[i].Iface != tc.iface || p.Empty() {
				t.Fatalf("plan:\n%s", render(p))
			}
			out := render(p)
			if line := "- nas " + tc.iface + "   " + tc.reason + "; its config is no longer on nas (forget only)"; !strings.Contains(out, line) {
				t.Errorf("plan doesn't say %q:\n%s", line, out)
			}
			if got := Summary(p); got != tc.summary {
				t.Errorf("summary %q, want %q", got, tc.summary)
			}
			log, err := l.rerun(tc.then)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(log, "nas: "+tc.iface+" is no longer there; forgot it") {
				t.Errorf("log: %v", log)
			}
			if strings.Contains(l.fakes["nas"].Log(), "remove") {
				t.Error("forgetting ran something on nas")
			}
			st := l.loadState()
			if sn := st.Networks["old"]; sn != nil && sn.Members["nas"] != nil {
				t.Errorf("the state file still records nas in old: %+v", sn)
			}
			if tc.name == "network deleted" && st.Networks["old"] != nil {
				t.Errorf("the state file still records old: %+v", st.Networks["old"])
			}
			before := l.fakes["nas"].Log()
			if _, p := l.plan(tc.then, Options{}); !p.Empty() || len(p.Removals) > 0 {
				t.Errorf("plan after:\n%s", render(p))
			}
			if strings.Contains(strings.TrimPrefix(l.fakes["nas"].Log(), before), tc.iface) {
				t.Error("the next plan still asks nas about " + tc.iface)
			}
		})
	}
}

// TestForgetOnlyIsAChange: a plan whose only change is to the state file
// is not "up to date", so "wglink apply" goes ahead and makes it. Before,
// a node gone from wglink.yaml was listed with "forget only" under
// "Everything is up to date.", and apply, which stops when nothing is to
// be done, never forgot it.
func TestForgetOnlyIsAChange(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(base+"  lab: {members: [pve1, nas, pi]}\n", Options{})
	gone := strings.Replace(base, "  pi: {exec: [x], endpoint: 192.168.1.30, service: none}\n", "", 1) + "  lab: {members: [pve1, nas]}\n"
	// Take pi out of lab first, then out of wglink.yaml, with its
	// interface left on it.
	st := l.loadState()
	l.apply(base+"  lab: {members: [pve1, nas]}\n", Options{Nodes: []string{"pve1", "nas"}})
	if l.loadState().Networks["lab"].Members["pi"] == nil {
		t.Fatalf("pi should still be recorded: %+v", st.Networks["lab"])
	}
	_, p := l.plan(gone, Options{})
	if p.Empty() || len(p.Removals) != 1 || !p.Removals[0].Gone || Summary(p) != "0 to create, 0 to change live, 0 to restart, 0 to remove. 1 to forget in the state file only." {
		t.Fatalf("plan:\n%s", render(p))
	}
	log, err := l.rerun(gone)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(log, "pi: no longer in wglink.yaml; forgot its wg-lab") {
		t.Errorf("log: %v", log)
	}
	if l.loadState().Networks["lab"].Members["pi"] != nil {
		t.Error("pi is still recorded")
	}
	if _, p := l.plan(gone, Options{}); !p.Empty() || len(p.Removals) > 0 || len(p.Warnings) > 0 {
		t.Errorf("plan after:\n%s", render(p))
	}
}

// TestForgetAManualMember: a manual node can't be asked, and wglink can
// remove nothing on it. When its network is deleted, its record goes, and
// the plan says to delete its config there by hand. Before, the record
// stayed, and with it the network, for good.
func TestForgetAManualMember(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	withPhone := strings.Replace(base, "nodes:\n", "nodes:\n  phone: {manual: {}, endpoint: none}\n", 1)
	l.apply(withPhone+"  lab: {members: [pve1, nas, phone]}\n", Options{})
	if l.loadState().Networks["lab"].Members["phone"] == nil {
		t.Fatal("phone isn't recorded")
	}
	then := withPhone + "  {}\n"
	_, p := l.plan(then, Options{})
	i := slices.IndexFunc(p.Removals, func(r *Removal) bool { return r.Node == "phone" })
	if i < 0 || !p.Removals[i].Forget {
		t.Fatalf("plan:\n%s", render(p))
	}
	if line := "- phone wg-lab   network removed from wglink.yaml; phone is a manual node: delete its config for lab there by hand (forget only)"; !strings.Contains(render(p), line) {
		t.Errorf("plan doesn't say %q:\n%s", line, render(p))
	}
	if _, err := l.rerun(then); err != nil {
		t.Fatal(err)
	}
	if st := l.loadState(); len(st.Networks) != 0 {
		t.Errorf("state: %+v", st.Networks)
	}
}

// TestForgetAnInterfaceThatRunsWithoutItsConfig: the config is gone, as
// after a removal whose answer was lost, but a link of that name still
// runs. wglink can't remove it (it has no config that says it is
// wglink's), so it forgets the record and says so.
func TestForgetAnInterfaceThatRunsWithoutItsConfig(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(base+"  lab: {members: [pve1, nas]}\n  old: {members: [pve1, nas]}\n", Options{})
	if err := os.Remove(filepath.Join(l.fakes["nas"].Dir, "wg-old.conf")); err != nil {
		t.Fatal(err)
	}
	then := base + "  lab: {members: [pve1, nas]}\n"
	_, p := l.plan(then, Options{})
	i := slices.IndexFunc(p.Removals, func(r *Removal) bool { return r.Node == "nas" })
	if i < 0 || !p.Removals[i].Forget {
		t.Fatalf("plan:\n%s", render(p))
	}
	if w := "nas: wg-old still runs there, without a config from wglink, so wglink forgets it and leaves it alone; take it down by hand if nothing else uses it"; !slices.Contains(p.Warnings, w) {
		t.Errorf("warnings: %q", p.Warnings)
	}
}

// TestADeletedNetworkGoesWithItsLastMember: the state file drops a network
// deleted from wglink.yaml in the same save as its last member, so an
// apply cut off after the removals leaves no empty record behind.
func TestADeletedNetworkGoesWithItsLastMember(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(base+"  lab: {members: [pve1, nas]}\n  old: {members: [pve1, nas]}\n", Options{})
	then := base + "  lab: {members: [pve1, nas], keepalive: 25}\n"
	// Both removals, then the first write, which is cut off.
	c := &cut{at: 3}
	s := l.cutSession(then, c)
	p, _ := s.Plan(ctx, Options{})
	c.armed = true
	if err := s.Apply(ctx, p, func(string, ...any) {}); err == nil || !slices.Equal(c.calls, []string{"nas remove wg-old", "pve1 remove wg-old", "pve1 write wg-lab"}) {
		t.Fatalf("apply = %v, calls %v", err, c.calls)
	}
	if sn := l.loadState().Networks["old"]; sn != nil {
		t.Errorf("the state file still records old: %+v", sn)
	}
}

// TestForgetOnlyWhatWasAsked: a member keeps its record when its node
// can't be reached, since what is left on it is unknown, and when --node
// leaves the node out.
func TestForgetOnlyWhatWasAsked(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(base+"  lab: {members: [pve1, nas]}\n  old: {members: [pve1, nas]}\n", Options{})
	if err := os.Remove(filepath.Join(l.fakes["nas"].Dir, "wg-old.conf")); err != nil {
		t.Fatal(err)
	}
	then := base + "  lab: {members: [pve1, nas]}\n"
	forgets := func(p *Plan) bool {
		return slices.ContainsFunc(p.Removals, func(r *Removal) bool { return r.Node == "nas" })
	}
	if _, p := l.plan(then, Options{Nodes: []string{"pve1"}}); forgets(p) {
		t.Errorf("--node pve1 forgets nas:\n%s", render(p))
	}
	l.fakes["nas"].Fail("ssh: connect to host nas port 22: No route to host")
	if _, p := l.plan(then, Options{}); forgets(p) || len(p.Problems) == 0 {
		t.Errorf("plan with nas unreachable:\n%s", render(p))
	}
}
