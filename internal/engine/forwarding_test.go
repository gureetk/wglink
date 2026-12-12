package engine

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/runner"
)

// F-01: a hub that something other than wglink started, as an rc script at
// boot or "wg-quick up" by hand on a node without systemd, runs without
// forwarding, so its spokes don't reach each other; wglink's plan said
// "up to date". The plan now lists it as a live change, and apply turns
// forwarding on there and changes nothing else.

// piHub has its hub on pi, which has no systemd (service: none), as the
// Alpine hub of the final check's s22.
const piHub = base + "  lab: {members: [pve1, nas, pi], hub: pi}\n"

const forwardingOff = "forwarding is off, turn it on"

// restartByHand takes iface down and up again with wg-quick, as someone
// other than wglink does: the new link forwards nothing.
func (l *lab) restartByHand(nodeName, iface string) {
	l.t.Helper()
	f := l.fakes[nodeName]
	f.WgQuick("down", iface)
	f.WgQuick("up", iface)
	if got := f.Forwarding(iface, "ipv4"); got != "0" {
		l.t.Fatalf("%s forwards after a restart by hand: %q", nodeName, got)
	}
}

// setForwarding writes a fake's forwarding file for iface: IPv4's
// forwarding, or IPv6's force_forwarding; "-" removes it, as on a kernel
// that has no such file. iface "all" with ipv6 is the whole machine's.
func setForwarding(t *testing.T, l *lab, nodeName, iface, family, value string) {
	t.Helper()
	file := map[string]string{"ipv4": "forwarding", "ipv6": "force_forwarding"}[family]
	if iface == "all" {
		file = "forwarding"
	}
	path := filepath.Join(l.fakes[nodeName].Sysctl, "net", family, "conf", iface, file)
	if value == "-" {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
		t.Fatal(err)
	}
}

// labFiles is every file of the lab with its mode and content: each
// fake's config directory and systemd's, and the inventory's directory
// with wglink.yaml and the state file.
func labFiles(t *testing.T, l *lab) map[string]string {
	t.Helper()
	out := map[string]string{}
	add := func(label, root string) {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			out[label+":"+rel] = fmt.Sprintf("%v %q", info.Mode(), b)
			return nil
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
	}
	for name, f := range l.fakes {
		add(name+" dir", f.Dir)
		add(name+" units", f.Units)
	}
	add("inventory", l.dir)
	return out
}

// sameFiles fails t if the lab's files aren't the ones in before.
func sameFiles(t *testing.T, l *lab, before map[string]string) {
	t.Helper()
	after := labFiles(t, l)
	for _, name := range slices.Sorted(maps.Keys(before)) {
		if after[name] != before[name] {
			t.Errorf("%s changed:\n%s\nnow:\n%s", name, before[name], after[name])
		}
	}
	for _, name := range slices.Sorted(maps.Keys(after)) {
		if _, ok := before[name]; !ok {
			t.Errorf("%s is new: %s", name, after[name])
		}
	}
}

// changedNothing fails t if a fake ran a command since before that can
// change something: any but wg show, systemctl show and systemctl is-*.
// That leaves out every start, stop, restart, reload (wg syncconf, wg
// set) and timer (systemd-run).
func changedNothing(t *testing.T, l *lab, before map[string]string) {
	t.Helper()
	for name, f := range l.fakes {
		for _, call := range strings.Split(strings.TrimSpace(strings.TrimPrefix(f.Log(), before[name])), "\n") {
			switch {
			case call == "", strings.HasPrefix(call, "wg show "),
				strings.HasPrefix(call, "systemctl show "), strings.HasPrefix(call, "systemctl is-"):
			default:
				t.Errorf("%s ran %q", name, call)
			}
		}
	}
}

// applyLog applies p and returns what it logged.
func applyLog(t *testing.T, s *Session, p *Plan) ([]string, error) {
	t.Helper()
	if len(p.Problems) > 0 {
		t.Fatalf("problems: %q", p.Problems)
	}
	var log []string
	err := s.Apply(ctx, p, func(f string, a ...any) { log = append(log, fmt.Sprintf(f, a...)) })
	return log, err
}

// TestHubStartedByHand is the final check's s22 with fakes: the hub is
// restarted by hand with wg-quick. The plan lists it as a live change,
// counted like any other, and apply turns forwarding on: no file written,
// no restart, no reload, no timer, the state file as it was. The plan
// after it is up to date, and a second apply does nothing.
func TestHubStartedByHand(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(piHub, Options{})
	pi := l.fakes["pi"]
	if pi.Forwarding("wg-lab", "ipv4") != "1" {
		t.Fatal("pi doesn't forward after the apply that set it up")
	}
	_, upToDate := l.plan(piHub, Options{})
	if !upToDate.Empty() {
		t.Fatalf("plan after the first apply:\n%s", render(upToDate))
	}

	l.restartByHand("pi", "wg-lab")
	s, p := l.plan(piHub, Options{})
	m := members(p, "lab")
	if m["pi"].Action != Live || reasons(m["pi"]) != forwardingOff || !m["pi"].forwardOnly || m["pi"].Drift {
		t.Errorf("pi: action %v, reasons %q, forward only %v, drift %v", m["pi"].Action, reasons(m["pi"]), m["pi"].forwardOnly, m["pi"].Drift)
	}
	if m["pve1"].Action != Keep || m["nas"].Action != Keep {
		t.Errorf("spokes:\n%s", render(p))
	}
	if c, live, r, d := p.Changes(); c != 0 || live != 1 || r != 0 || d != 0 || p.Empty() {
		t.Errorf("changes: %d %d %d %d", c, live, r, d)
	}
	out := render(p)
	for _, want := range []string{"pi", "10.99.0.3", forwardingOff + " (live)", "0 to create, 1 to change live, 0 to restart, 0 to remove."} {
		if !strings.Contains(out, want) {
			t.Errorf("plan lacks %q:\n%s", want, out)
		}
	}
	// No warning that a change can cut wglink off, or anything else new.
	if !slices.Equal(p.Warnings, upToDate.Warnings) {
		t.Errorf("warnings %q, before the restart %q", p.Warnings, upToDate.Warnings)
	}

	files, calls := labFiles(t, l), l.logs()
	log, err := applyLog(t, s, p)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"pi: turned on forwarding for wg-lab"}; !slices.Equal(log, want) {
		t.Errorf("apply logged %q, want %q", log, want)
	}
	if pi.Forwarding("wg-lab", "ipv4") != "1" || !pi.Up("wg-lab") {
		t.Errorf("pi: forwarding %q, up %v", pi.Forwarding("wg-lab", "ipv4"), pi.Up("wg-lab"))
	}
	// An IPv4 hub: IPv6's is left as it is.
	if got := pi.Forwarding("wg-lab", "ipv6"); got != "0" {
		t.Errorf("pi's IPv6 forwarding %q", got)
	}
	sameFiles(t, l, files)
	changedNothing(t, l, calls)

	s, p = l.plan(piHub, Options{})
	if !p.Empty() || !strings.Contains(render(p), "Everything is up to date.") {
		t.Errorf("plan after the repair:\n%s", render(p))
	}
	files, calls = labFiles(t, l), l.logs()
	if log, err := applyLog(t, s, p); err != nil || len(log) != 0 {
		t.Errorf("second apply: %v, logged %q", err, log)
	}
	sameFiles(t, l, files)
	changedNothing(t, l, calls)
}

// TestHubForwardingNothingToDo: only a hub's interface that is up and that
// the probe found with forwarding off is a change. A hub that is down gets
// started, as before, which turns forwarding on with it; a spoke, or a
// member of a network without a hub, doesn't forward; a value the probe
// can't tell, or no file to tell it, is nothing to do.
func TestHubForwardingNothingToDo(t *testing.T) {
	mesh := base + "  lab: {members: [pve1, nas, pi]}\n"
	for _, c := range []struct {
		name  string
		yaml  string
		setup func(t *testing.T, l *lab)
	}{
		{"spoke started by hand", piHub, func(t *testing.T, l *lab) { l.restartByHand("nas", "wg-lab") }},
		{"no hub", mesh, func(t *testing.T, l *lab) { l.restartByHand("pi", "wg-lab") }},
		{"on, as with ip_forward", piHub, func(t *testing.T, l *lab) {
			l.restartByHand("pi", "wg-lab")
			setForwarding(t, l, "pi", "wg-lab", "ipv4", "1\n")
		}},
		{"no file", piHub, func(t *testing.T, l *lab) {
			l.restartByHand("pi", "wg-lab")
			setForwarding(t, l, "pi", "wg-lab", "ipv4", "-")
		}},
		{"2", piHub, func(t *testing.T, l *lab) {
			l.restartByHand("pi", "wg-lab")
			setForwarding(t, l, "pi", "wg-lab", "ipv4", "2\n")
		}},
		{"empty", piHub, func(t *testing.T, l *lab) {
			l.restartByHand("pi", "wg-lab")
			setForwarding(t, l, "pi", "wg-lab", "ipv4", "")
		}},
		{"0 and more", piHub, func(t *testing.T, l *lab) {
			l.restartByHand("pi", "wg-lab")
			setForwarding(t, l, "pi", "wg-lab", "ipv4", "0\n0\n")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas", "pi")
			l.apply(c.yaml, Options{})
			c.setup(t, l)
			_, p := l.plan(c.yaml, Options{})
			if !p.Empty() || len(p.Problems) > 0 {
				t.Errorf("plan:\n%s", render(p))
			}
		})
	}

	t.Run("hub down", func(t *testing.T) {
		l := newLab(t, "pve1", "nas", "pi")
		l.apply(piHub, Options{})
		l.fakes["pi"].WgQuick("down", "wg-lab")
		_, p := l.plan(piHub, Options{})
		if m := members(p, "lab")["pi"]; m.Action != Start || reasons(m) != "interface is down" || m.forwardOnly {
			t.Errorf("pi: action %v, reasons %q, forward only %v", m.Action, reasons(m), m.forwardOnly)
		}
		// Starting it turns forwarding on, as every start wglink makes does.
		l.apply(piHub, Options{})
		if got := l.fakes["pi"].Forwarding("wg-lab", "ipv4"); got != "1" {
			t.Errorf("pi's forwarding after the start: %q", got)
		}
	})
}

// TestHubForwardingInScope: --node and --net plan only what they select.
func TestHubForwardingInScope(t *testing.T) {
	two := piHub + "  two: {members: [pve1, nas]}\n"
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(two, Options{})
	l.restartByHand("pi", "wg-lab")
	pi := l.fakes["pi"]

	for _, opts := range []Options{{Nodes: []string{"nas"}}, {Networks: []string{"two"}}, {Nodes: []string{"pve1", "nas"}, Networks: []string{"lab"}}} {
		s, p := l.plan(two, opts)
		if !p.Empty() {
			t.Errorf("%+v:\n%s", opts, render(p))
		}
		if m := members(p, "lab")["pi"]; m != nil && (m.Action != Skip || reasons(m) != "not selected") {
			t.Errorf("%+v: pi %v %q", opts, m.Action, reasons(m))
		}
		if _, err := applyLog(t, s, p); err != nil {
			t.Fatal(err)
		}
		if pi.Forwarding("wg-lab", "ipv4") != "0" {
			t.Fatalf("%+v turned on pi's forwarding", opts)
		}
	}

	for _, opts := range []Options{{Nodes: []string{"pi"}}, {Networks: []string{"lab"}}} {
		_, p := l.plan(two, opts)
		if m := members(p, "lab")["pi"]; m.Action != Live || reasons(m) != forwardingOff {
			t.Errorf("%+v:\n%s", opts, render(p))
		}
	}
	s, p := l.plan(two, Options{Nodes: []string{"pi"}, Networks: []string{"lab"}})
	log, err := applyLog(t, s, p)
	if err != nil || !slices.Equal(log, []string{"pi: turned on forwarding for wg-lab"}) || pi.Forwarding("wg-lab", "ipv4") != "1" {
		t.Errorf("apply: %v %q, forwarding %q", err, log, pi.Forwarding("wg-lab", "ipv4"))
	}
}

// TestHubForwardingBothFamilies: a hub with IPv6 addresses forwards both
// families; the plan names the one that is off when only one is, and
// counts IPv6 as on when the whole machine forwards it. A kernel without
// IPv6's file for one interface (before Linux 6.17) has only IPv4's to go
// by: the plan's warning about IPv6 forwarding covers the rest.
func TestHubForwardingBothFamilies(t *testing.T) {
	hub6 := base + "  lab: {members: [pve1, nas, pi], hub: pi, ipv6: auto}\n"
	for _, c := range []struct {
		name   string
		setup  func(t *testing.T, l *lab)
		reason string
	}{
		{"both off", func(t *testing.T, l *lab) {}, forwardingOff},
		{"IPv6 off", func(t *testing.T, l *lab) { setForwarding(t, l, "pi", "wg-lab", "ipv4", "1\n") }, "IPv6 forwarding is off, turn it on"},
		{"IPv4 off", func(t *testing.T, l *lab) { setForwarding(t, l, "pi", "wg-lab", "ipv6", "1\n") }, "IPv4 forwarding is off, turn it on"},
		{"IPv6 on for the machine", func(t *testing.T, l *lab) { setForwarding(t, l, "pi", "all", "ipv6", "1\n") }, "IPv4 forwarding is off, turn it on"},
		{"no IPv6 file", func(t *testing.T, l *lab) { setForwarding(t, l, "pi", "wg-lab", "ipv6", "-") }, "IPv4 forwarding is off, turn it on"},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas", "pi")
			l.apply(hub6, Options{})
			pi := l.fakes["pi"]
			if pi.Forwarding("wg-lab", "ipv4") != "1" || pi.Forwarding("wg-lab", "ipv6") != "1" {
				t.Fatal("pi doesn't forward after the apply that set it up")
			}
			l.restartByHand("pi", "wg-lab")
			c.setup(t, l)
			s, p := l.plan(hub6, Options{})
			if m := members(p, "lab")["pi"]; m.Action != Live || reasons(m) != c.reason || !m.forwardOnly {
				t.Errorf("pi: action %v, reasons %q\n%s", m.Action, reasons(m), render(p))
			}
			files := labFiles(t, l)
			if _, err := applyLog(t, s, p); err != nil {
				t.Fatal(err)
			}
			sameFiles(t, l, files)
			want6 := "1"
			if c.name == "no IPv6 file" {
				want6 = ""
			}
			if pi.Forwarding("wg-lab", "ipv4") != "1" || pi.Forwarding("wg-lab", "ipv6") != want6 {
				t.Errorf("pi forwards IPv4 %q, IPv6 %q", pi.Forwarding("wg-lab", "ipv4"), pi.Forwarding("wg-lab", "ipv6"))
			}
			if _, p := l.plan(hub6, Options{}); !p.Empty() {
				t.Errorf("plan after the repair:\n%s", render(p))
			}
		})
	}
}

// TestHubForwardingWithRoutes: a hub with a routed subnet, and members
// with theirs, is repaired the same way.
func TestHubForwardingWithRoutes(t *testing.T) {
	yaml := base + "  lab:\n    hub: pi\n    members:\n      pve1: {routes: [192.168.10.0/24]}\n      nas: auto\n      pi: {routes: [192.168.30.0/24]}\n"
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(yaml, Options{})
	conf := l.conf("pi", "wg-lab")
	l.restartByHand("pi", "wg-lab")
	s, p := l.plan(yaml, Options{})
	if m := members(p, "lab")["pi"]; m.Action != Live || reasons(m) != forwardingOff || !m.forwardOnly {
		t.Fatalf("plan:\n%s", render(p))
	}
	if _, err := applyLog(t, s, p); err != nil {
		t.Fatal(err)
	}
	if l.fakes["pi"].Forwarding("wg-lab", "ipv4") != "1" || l.conf("pi", "wg-lab") != conf {
		t.Errorf("pi: forwarding %q", l.fakes["pi"].Forwarding("wg-lab", "ipv4"))
	}
}

// TestHubForwardingWithOtherChanges: a hub that has another change to
// make is written as before, and the write turns forwarding on (write.sh
// runs forward after each load); the plan says so too.
func TestHubForwardingWithOtherChanges(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(piHub, Options{})
	l.restartByHand("pi", "wg-lab")
	changed := strings.Replace(piHub, "hub: pi", "hub: pi, keepalive: 25", 1)
	s, p := l.plan(changed, Options{})
	m := members(p, "lab")["pi"]
	if m.Action != Live || m.forwardOnly || !strings.HasSuffix(reasons(m), "; "+forwardingOff) || len(m.Reasons) < 2 {
		t.Fatalf("pi: action %v, reasons %q, forward only %v", m.Action, reasons(m), m.forwardOnly)
	}
	log, err := applyLog(t, s, p)
	if err != nil || !slices.Contains(log, "pi: updated live wg-lab") || slices.Contains(log, "pi: turned on forwarding for wg-lab") {
		t.Errorf("apply: %v %q", err, log)
	}
	if l.fakes["pi"].Forwarding("wg-lab", "ipv4") != "1" || !strings.Contains(l.conf("pi", "wg-lab"), "PersistentKeepalive = 25") {
		t.Errorf("pi: forwarding %q\n%s", l.fakes["pi"].Forwarding("wg-lab", "ipv4"), l.conf("pi", "wg-lab"))
	}
}

// TestHubForwardingBesideAWaitingChange: a hub whose last change is still
// waiting for its confirmation gets it settled, by a write, which turns
// forwarding on with it; turning forwarding on alone doesn't settle it.
func TestHubForwardingBesideAWaitingChange(t *testing.T) {
	// pve1 last, so that its confirmation is the last step of an apply.
	hubFirst := base + "  lab: {members: [nas, pi, pve1], hub: pve1}\n"
	hubFirst25 := base + "  lab: {members: [nas, pi, pve1], hub: pve1, keepalive: 25}\n"
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(hubFirst, Options{})
	f := l.fakes["pve1"]
	l.lose("pve1")
	if err := l.applyErr(hubFirst25, Options{}); err == nil || !f.Timer("wg-lab") {
		t.Fatalf("apply = %v, timer %v", err, f.Timer("wg-lab"))
	}
	l.restartByHand("pve1", "wg-lab")
	l.reach("pve1")

	s, p := l.plan(hubFirst25, Options{})
	m := members(p, "lab")["pve1"]
	if m.Action == Keep || m.forwardOnly || !strings.HasPrefix(reasons(m), "settle a change that wasn't confirmed") || !strings.Contains(reasons(m), forwardingOff) {
		t.Fatalf("pve1: action %v, reasons %q, forward only %v", m.Action, reasons(m), m.forwardOnly)
	}
	if _, err := applyLog(t, s, p); err != nil {
		t.Fatal(err)
	}
	if f.Forwarding("wg-lab", "ipv4") != "1" || f.Timer("wg-lab") || exists(filepath.Join(f.Dir, ".wg-lab.pending")) {
		t.Errorf("pve1: forwarding %q, timer %v", f.Forwarding("wg-lab", "ipv4"), f.Timer("wg-lab"))
	}
	if _, p := l.plan(hubFirst25, Options{}); !p.Empty() {
		t.Errorf("plan after:\n%s", render(p))
	}
}

// TestHubForwardingOverSSH: turning forwarding on can't cut wglink off
// from a node, so on an SSH node it arms no timer and takes no new
// connection to confirm anything, and the plan doesn't warn about a change
// that could cut wglink off, even where wglink reaches the node inside
// the tunnel's subnet and nothing there could undo a change.
func TestHubForwardingOverSSH(t *testing.T) {
	for _, hub := range []string{"pve1", "pi"} {
		t.Run(hub, func(t *testing.T) {
			yaml := base + "  lab: {members: [pve1, nas, pi], hub: " + hub + "}\n"
			l := newLab(t, "pve1", "nas", "pi")
			l.apply(yaml, Options{})
			var fresh atomic.Int32
			l.sshLike(func(name string) runner.Runner { return countingRunner{l.fakes[name].Runner(), &fresh} }, "pve1", "nas", "pi")
			l.hosts = map[string]string{"pve1": "10.99.0.1", "nas": "10.99.0.2", "pi": "10.99.0.3"}
			l.restartByHand(hub, "wg-lab")

			s, p := l.plan(yaml, Options{})
			if m := members(p, "lab")[hub]; m.Action != Live || !m.forwardOnly {
				t.Fatalf("plan:\n%s", render(p))
			}
			for _, w := range p.Warnings {
				if strings.Contains(w, "cut") {
					t.Errorf("warning: %s", w)
				}
			}
			calls := l.logs()
			if _, err := applyLog(t, s, p); err != nil {
				t.Fatal(err)
			}
			if n := fresh.Load(); n != 0 {
				t.Errorf("%d scripts ran over a new connection", n)
			}
			changedNothing(t, l, calls)
			if l.fakes[hub].Timer("wg-lab") || l.fakes[hub].Forwarding("wg-lab", "ipv4") != "1" {
				t.Errorf("%s: timer %v, forwarding %q", hub, l.fakes[hub].Timer("wg-lab"), l.fakes[hub].Forwarding("wg-lab", "ipv4"))
			}
		})
	}
}

// TestHubForwardingOnlyAsPlanned: apply turns forwarding on only over the
// config the plan saw, on an interface that is still up; otherwise it
// changes nothing and says to plan again (node.StaleError).
func TestHubForwardingOnlyAsPlanned(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(l *lab)
	}{
		{"config edited", func(l *lab) {
			l.fakes["pi"].WriteFile("wg-lab.conf", strings.Replace(l.conf("pi", "wg-lab"), "ListenPort = 51820", "ListenPort = 51821", 1))
		}},
		{"interface down", func(l *lab) { l.fakes["pi"].WgQuick("down", "wg-lab") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas", "pi")
			l.apply(piHub, Options{})
			l.restartByHand("pi", "wg-lab")
			s, p := l.plan(piHub, Options{})
			if m := members(p, "lab")["pi"]; !m.forwardOnly {
				t.Fatalf("plan:\n%s", render(p))
			}
			c.change(l)
			files := labFiles(t, l)
			state, _ := os.ReadFile(filepath.Join(l.dir, "wglink.state.json"))
			_, err := applyLog(t, s, p)
			var stale *node.StaleError
			if !errors.As(err, &stale) || !strings.Contains(err.Error(), "turning on forwarding for wg-lab on pi") || !strings.Contains(err.Error(), "plan again") {
				t.Errorf("apply = %v", err)
			}
			sameFiles(t, l, files)
			if now, _ := os.ReadFile(filepath.Join(l.dir, "wglink.state.json")); string(now) != string(state) {
				t.Error("the state file changed")
			}
			if got := l.fakes["pi"].Forwarding("wg-lab", "ipv4"); got == "1" {
				t.Error("pi forwards")
			}
		})
	}
}
