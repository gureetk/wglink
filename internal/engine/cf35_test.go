package engine

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/runner"
)

// CF-35: when wglink reaches an SSH node at an address inside the subnet
// of a network the plan changes on that node, the change can cut wglink
// off from it, and the plan says so.

const cf35Net = base + "  lab: {members: [pve1, nas, pi], subnet: 10.99.0.0/24, port: 51820}\n"

// cf35Lab is a lab where lab is applied, pve1 and nas are reached over
// SSH, and sshHost says which host each of them is reached at.
func cf35Lab(t *testing.T, sshHost map[string]string) *lab {
	t.Helper()
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(cf35Net, Options{})
	l.sshLike(func(name string) runner.Runner { return l.fakes[name].Runner() }, "pve1", "nas")
	l.hosts = sshHost
	return l
}

// cf35Plan is l.plan without the session.
func cf35Plan(l *lab, yaml string, opts Options) *Plan {
	l.t.Helper()
	_, p := l.plan(yaml, opts)
	return p
}

// cf35Warnings returns the warnings of p that are about reaching a node
// inside a tunnel's subnet.
func cf35Warnings(p *Plan) []string {
	var out []string
	for _, w := range p.Warnings {
		if strings.Contains(w, "wglink reaches it at") {
			out = append(out, w)
		}
	}
	return out
}

func TestSSHHostInsideTheSubnetWarns(t *testing.T) {
	l := cf35Lab(t, map[string]string{"pve1": "10.99.0.1", "nas": "192.168.1.20"})
	// A new keepalive is a live change on every member.
	changed := strings.Replace(cf35Net, "port: 51820", "port: 51820, keepalive: 25", 1)
	p := cf35Plan(l, changed, Options{})
	if len(p.Problems) > 0 {
		t.Fatalf("problems: %q", p.Problems)
	}
	if m := members(p, "lab"); m["pve1"].Action != Live || m["nas"].Action != Live {
		t.Fatalf("plan:\n%s", render(p))
	}
	want := []string{"pve1: wglink reaches it at 10.99.0.1, an address in lab's subnet 10.99.0.0/24, so a change to wg-lab there can cut wglink off from it. The apply then can't confirm the change, and pve1 undoes it within 1m0s. Point the node's ssh: at an address that doesn't depend on this tunnel, such as its LAN address, before you change it"}
	if got := cf35Warnings(p); !slices.Equal(got, want) {
		t.Errorf("warnings:\n%q\nwant:\n%q", got, want)
	}
	if out := render(p); !strings.Contains(out, "wglink reaches it at 10.99.0.1") {
		t.Errorf("the plan doesn't show it:\n%s", out)
	}
}

func TestSSHHostInsideTheSubnetWhereNothingUndoesIt(t *testing.T) {
	changed := strings.Replace(cf35Net, "port: 51820", "port: 51820, keepalive: 25", 1)
	const point = ". Point the node's ssh: at an address that doesn't depend on this tunnel, such as its LAN address, before you change it"
	for _, c := range []struct {
		name string
		opts Options
		node string
		want string
	}{
		{"--no-revert", Options{NoRevert: true}, "pve1", "pve1: wglink reaches it at 10.99.0.1, an address in lab's subnet 10.99.0.0/24, so a change to wg-lab there can cut wglink off from it, and with --no-revert nothing undoes the change" + point},
		{"no systemd", Options{}, "pi", "pi: wglink reaches it at 10.99.0.3, an address in lab's subnet 10.99.0.0/24, so a change to wg-lab there can cut wglink off from it, and as pi has no systemd, nothing there undoes the change" + point},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := cf35Lab(t, map[string]string{"pve1": "10.99.0.1", "nas": "192.168.1.20", "pi": "10.99.0.3"})
			l.sshLike(func(name string) runner.Runner { return l.fakes[name].Runner() }, "pve1", "nas", "pi")
			p := cf35Plan(l, changed, c.opts)
			var got []string
			for _, w := range cf35Warnings(p) {
				if strings.HasPrefix(w, c.node+":") {
					got = append(got, w)
				}
			}
			if !slices.Equal(got, []string{c.want}) {
				t.Errorf("warnings:\n%q\nwant:\n%q", got, c.want)
			}
		})
	}
}

func TestSSHHostOutsideTheSubnetIsLeftAlone(t *testing.T) {
	changed := strings.Replace(cf35Net, "port: 51820", "port: 51820, keepalive: 25", 1)
	for _, c := range []struct {
		name  string
		hosts map[string]string
		yaml  string
	}{
		{"outside", map[string]string{"pve1": "192.168.1.10", "nas": "192.168.1.20"}, changed},
		{"a name", map[string]string{"pve1": "pve1.lan", "nas": "nas"}, changed},
		{"a name that holds the subnet's digits", map[string]string{"pve1": "10.99.0.1.example.com"}, changed},
		{"just outside the subnet", map[string]string{"pve1": "10.99.1.1", "nas": "10.98.255.255"}, changed},
		{"ssh -G fails", map[string]string{}, changed},
		{"an address with a zone, on no subnet", map[string]string{"pve1": "fe80::1%eth0"}, changed},
		// Inside the subnet, but nothing changes there.
		{"nothing changes", map[string]string{"pve1": "10.99.0.1", "nas": "10.99.0.2"}, cf35Net},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := cf35Lab(t, c.hosts)
			p := cf35Plan(l, c.yaml, Options{})
			if got := cf35Warnings(p); len(got) > 0 {
				t.Errorf("warnings: %q", got)
			}
		})
	}
}

// Only nodes the plan changes count: --node leaves the others out, and a
// node that isn't an SSH node has no connection to lose.
func TestSSHHostWarningFollowsTheChange(t *testing.T) {
	l := cf35Lab(t, map[string]string{"pve1": "10.99.0.1", "nas": "10.99.0.2", "pi": "10.99.0.3"})
	changed := strings.Replace(cf35Net, "port: 51820", "port: 51820, keepalive: 25", 1)

	p := cf35Plan(l, changed, Options{Nodes: []string{"nas"}})
	if got := cf35Warnings(p); len(got) != 1 || !strings.HasPrefix(got[0], "nas: wglink reaches it at 10.99.0.2") {
		t.Errorf("--node nas: warnings: %q", got)
	}
	// pi isn't reached over SSH here, so its "host" is nothing to lose.
	p = cf35Plan(l, changed, Options{})
	for _, w := range cf35Warnings(p) {
		if strings.HasPrefix(w, "pi:") {
			t.Errorf("warned about pi: %q", w)
		}
	}
}

// A subnet that is changing counts as the one the host is in: the change
// moves the node's address, and the host is the old one.
func TestSSHHostInTheSubnetBeingLeft(t *testing.T) {
	l := cf35Lab(t, map[string]string{"pve1": "10.99.0.1", "nas": "192.168.1.20"})
	moved := strings.Replace(cf35Net, "10.99.0.0/24", "10.50.0.0/24", 1)
	p := cf35Plan(l, moved, Options{})
	if len(p.Problems) > 0 {
		t.Fatalf("problems: %q", p.Problems)
	}
	if m := members(p, "lab"); m["pve1"].Action != Restart {
		t.Fatalf("plan:\n%s", render(p))
	}
	got := cf35Warnings(p)
	if len(got) != 1 || !strings.HasPrefix(got[0], "pve1: wglink reaches it at 10.99.0.1, an address in lab's subnet 10.99.0.0/24, ") {
		t.Errorf("warnings: %q", got)
	}
}

// And one that is being entered: an address already in the range a network
// is about to get, where its new routes and addresses meet the connection.
func TestSSHHostInTheSubnetBeingEntered(t *testing.T) {
	l := cf35Lab(t, map[string]string{"pve1": "10.50.0.1", "nas": "192.168.1.20"})
	moved := strings.Replace(cf35Net, "10.99.0.0/24", "10.50.0.0/24", 1)
	p := cf35Plan(l, moved, Options{})
	if m := members(p, "lab"); m["pve1"].Action != Restart {
		t.Fatalf("plan:\n%s", render(p))
	}
	got := cf35Warnings(p)
	if len(got) != 1 || !strings.HasPrefix(got[0], "pve1: wglink reaches it at 10.50.0.1, an address in lab's subnet 10.50.0.0/24, ") {
		t.Errorf("warnings: %q", got)
	}
}

func TestSSHHostInsideTheIPv6Subnet(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	v6 := strings.Replace(cf35Net, "port: 51820", "port: 51820, ipv6: 'fd12:3456:789a::/64'", 1)
	l.apply(v6, Options{})
	l.sshLike(func(name string) runner.Runner { return l.fakes[name].Runner() }, "pve1", "nas")
	l.hosts = map[string]string{"pve1": "fd12:3456:789a::1", "nas": "fd12:3456:789b::2"}
	changed := strings.Replace(v6, "port: 51820", "port: 51820, keepalive: 25", 1)
	p := cf35Plan(l, changed, Options{})
	got := cf35Warnings(p)
	if len(got) != 1 || !strings.HasPrefix(got[0], "pve1: wglink reaches it at fd12:3456:789a::1, an address in lab's subnet fd12:3456:789a::/64, ") {
		t.Errorf("warnings: %q", got)
	}
}

// Without a test's stand-in, the host of an SSH node is what ssh -G says,
// and a node reached any other way has none.
func TestSSHHostOfRealNodes(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\nif [ \"$1\" = -G ]; then echo 'user root'; echo 'hostname 10.99.0.1'; exit 0; fi\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	dir := t.TempDir()
	yaml := "version: 1\nnodes:\n  pve1: {ssh: 'root@pve1', endpoint: 192.168.1.10}\n  nas: {exec: [x], endpoint: 192.168.1.20}\n  me: {local: true, endpoint: none}\nnetworks:\n"
	if err := os.WriteFile(filepath.Join(dir, "wglink.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if h, ok := s.sshHost(ctx, "pve1"); !ok || h != "10.99.0.1" {
		t.Errorf("sshHost(pve1) = %q, %v", h, ok)
	}
	for _, name := range []string{"nas", "me", "nobody"} {
		if h, ok := s.sshHost(ctx, name); ok {
			t.Errorf("sshHost(%s) = %q, true", name, h)
		}
	}
}

// The host as ssh -G prints it can carry a zone, or be an IPv4 address in
// IPv6's form; the subnet it is in is the same.
func TestSSHHostSpelledAnotherWay(t *testing.T) {
	changed := strings.Replace(cf35Net, "port: 51820", "port: 51820, keepalive: 25", 1)
	l := cf35Lab(t, map[string]string{"pve1": "::ffff:10.99.0.1", "nas": "10.99.0.2%eth0"})
	got := cf35Warnings(cf35Plan(l, changed, Options{}))
	// nas's isn't an address at all: an IPv4 address has no zone.
	if len(got) != 1 || !strings.HasPrefix(got[0], "pve1: wglink reaches it at 10.99.0.1, an address in lab's subnet 10.99.0.0/24, ") {
		t.Errorf("warnings: %q", got)
	}

	v6 := strings.Replace(cf35Net, "port: 51820", "port: 51820, ipv6: 'fd12:3456:789a::/64'", 1)
	l = newLab(t, "pve1", "nas", "pi")
	l.apply(v6, Options{})
	l.sshLike(func(name string) runner.Runner { return l.fakes[name].Runner() }, "pve1")
	l.hosts = map[string]string{"pve1": "fd12:3456:789a::1%eth0"}
	got = cf35Warnings(cf35Plan(l, strings.Replace(v6, "port: 51820", "port: 51820, keepalive: 25", 1), Options{}))
	if len(got) != 1 || !strings.HasPrefix(got[0], "pve1: wglink reaches it at fd12:3456:789a::1, an address in lab's subnet fd12:3456:789a::/64, ") {
		t.Errorf("with a zone: warnings: %q", got)
	}
}

// A new interface has no connection running through it yet, and one that is
// down has none either: nothing to cut. The warning is for an interface
// that is up and changes.
func TestSSHHostWarningNeedsAnInterfaceThatRuns(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.sshLike(func(name string) runner.Runner { return l.fakes[name].Runner() }, "pve1", "nas")
	l.hosts = map[string]string{"pve1": "10.99.0.1", "nas": "10.99.0.2"}
	p := cf35Plan(l, cf35Net, Options{})
	if m := members(p, "lab"); m["pve1"].Action != Create {
		t.Fatalf("plan:\n%s", render(p))
	}
	if got := cf35Warnings(p); len(got) > 0 {
		t.Errorf("a new network: warnings: %q", got)
	}
}
