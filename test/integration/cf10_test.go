//go:build integration

package integration

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// exitCode is a command's exit status: 0 without an error, -1 if it
// didn't run.
func exitCode(err error) int {
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee):
		return ee.ExitCode()
	}
	return -1
}

// CF-10 with the real wg, wg-quick, ping and wireguard-go (or the kernel
// module): status reads handshakes after its pings, tests nothing on a
// node without ping, and tells a link that isn't WireGuard from an
// interface that is up.

// withoutPing runs the node's scripts with a PATH that has every tool of
// this machine's but ping, as on a node without it, until back is called.
func (l *lab) withoutPing(name string) (back func()) {
	l.t.Helper()
	dir := filepath.Join(l.work, name+"-noping")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		l.t.Fatal(err)
	}
	for _, d := range []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			if e.Name() == "ping" || e.Name() == "ping4" || e.Name() == "ping6" {
				continue
			}
			os.Symlink(filepath.Join(d, e.Name()), filepath.Join(dir, e.Name())) // the first one found wins, as in PATH
		}
	}
	wrapper := l.nodes[name].run[0]
	plain, err := os.ReadFile(wrapper)
	if err != nil {
		l.t.Fatal(err)
	}
	put := func(path string, text []byte) {
		if err := os.WriteFile(path+".new", text, 0o755); err != nil {
			l.t.Fatal(err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			l.t.Fatal(err)
		}
	}
	put(wrapper+".plain", plain)
	put(wrapper, []byte("#!/bin/sh\nexec \"$0.plain\" env PATH="+dir+" \"$@\"\n"))
	return func() { put(wrapper, plain) }
}

// restart takes the network's interface down and up on each node, so that
// no peer has a handshake yet.
func (l *lab) restart(iface string, names ...string) {
	l.t.Helper()
	for _, n := range names {
		l.mustOn(n, "wg-quick", "down", iface)
		l.mustOn(n, "wg-quick", "up", iface)
	}
	for _, n := range names {
		if hs := l.mustOn(n, "wg", "show", iface, "latest-handshakes"); !strings.HasSuffix(strings.TrimSpace(hs), "\t0") {
			l.t.Fatalf("%s has a handshake after the restart: %q", n, hs)
		}
	}
}

func TestStatusWithRealTools(t *testing.T) {
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.wglink("connect", "alpha", "bravo", "--name", "lab")
	l.wglink("apply", "--yes")
	addrs := l.addrs("lab")
	l.pingAll([]string{"alpha", "bravo"}, addrs)

	t.Run("handshakes after the pings", func(t *testing.T) {
		l := l.in(t)
		l.restart("wg-lab", "alpha", "bravo")
		// The pings bring the tunnel up, and the dump after them has the
		// handshake. Before, the dump came first: "idle, ping 0.1 ms".
		// Each link is pinged from one end: from both at once, the two
		// handshakes crossed and neither ping got through ("down, no
		// handshake yet, no ping reply" in 3 runs of 15).
		out := l.wglink("status", "--exit-code")
		if !strings.Contains(out, "alpha <-> bravo  ok  handshake ") || !strings.Contains(out, ", ping ") {
			t.Errorf("status:\n%s", out)
		}
	})

	t.Run("no ping on either node", func(t *testing.T) {
		l := l.in(t)
		defer l.withoutPing("alpha")()
		defer l.withoutPing("bravo")()
		l.restart("wg-lab", "alpha", "bravo")
		// Before: "down  no handshake yet, no ping reply".
		out, err := l.tryWglink("status", "--exit-code")
		if code := exitCode(err); code != 2 || !strings.Contains(out, "alpha <-> bravo  idle  no handshake yet, not tested: no ping on alpha or bravo") {
			t.Errorf("status --exit-code = %d:\n%s", code, out)
		}
	})

	t.Run("a link that isn't WireGuard", func(t *testing.T) {
		l := l.in(t)
		l.mustOn("bravo", "wg-quick", "down", "wg-lab")
		// Any link that isn't WireGuard's will do.
		l.mustOn("bravo", "ip", "link", "add", "wg-lab", "type", "veth", "peer", "name", "wg-lab-peer")
		l.mustOn("bravo", "ip", "link", "set", "dev", "wg-lab", "up")
		defer func() {
			l.mustOn("bravo", "ip", "link", "del", "wg-lab")
			l.mustOn("bravo", "wg-quick", "up", "wg-lab")
		}()
		// Before: bravo "up", and "bravo doesn't list alpha as a peer;
		// run wglink apply", which apply refuses.
		out, err := l.tryWglink("status", "--exit-code")
		if code := exitCode(err); code != 2 ||
			!strings.Contains(out, "  bravo  "+addrs["bravo"]) || !strings.Contains(out, "down, wg-lab there is a link that isn't WireGuard") ||
			!strings.Contains(out, "alpha <-> bravo  missing  wg-lab on bravo is a link that isn't WireGuard") {
			t.Errorf("status --exit-code = %d:\n%s", code, out)
		}
		local, _ := l.on("bravo", bin, "status", "--local", "--no-ping")
		if !strings.Contains(local, "interface wg-lab   network lab   "+addrs["bravo"]+"/24   udp/51820   a link that isn't WireGuard") {
			t.Errorf("status --local on bravo:\n%s", local)
		}
	})

	t.Run("a member nobody can dial", func(t *testing.T) {
		l := l.in(t)
		// charlie is behind NAT (endpoint none, no keepalive), after alpha
		// in member order: after both restart, only charlie can start a
		// handshake. alpha pings first and gets no reply; charlie pings in
		// a second round and gets one. Before (Stage 5 sign-off, change 1),
		// only alpha pinged: "down  no handshake yet, no ping reply", and
		// --exit-code 2, for a link that works.
		nd := l.netnsNode("charlie", 3)
		l.wglink("node", "add", "charlie", "--exec", nd.run[0], "--endpoint", "none", "--service", "none")
		l.wglink("connect", "alpha", "charlie", "--name", "nat")
		l.wglink("apply", "--yes")
		l.restart("wg-nat", "alpha", "charlie")
		out, err := l.tryWglink("status", "--exit-code", "--net", "nat")
		if code := exitCode(err); code != 0 || !strings.Contains(out, "alpha <-> charlie  ok  handshake ") || !strings.Contains(out, ", ping ") {
			t.Errorf("status --exit-code = %d:\n%s", code, out)
		}
	})
}
