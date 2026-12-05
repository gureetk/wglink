//go:build integration

package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// cantList makes wg on a namespace node fail to list interfaces, as it does
// on Ubuntu 26.04 where /run/wireguard exists: AppArmor's profile for wg
// denies it that directory, so "wg show", "wg show all ..." and
// "wg show interfaces" fail with "Unable to list interfaces: Permission
// denied", while "wg show IFACE ..." still works. wg-quick calls wg too,
// so "wg-quick down" fails the same way. The returned function undoes it.
//
// A wg in front of the real one on the node's PATH does that here, so the
// test doesn't depend on the machine's AppArmor profiles.
func (l *lab) cantList(name string) (undo func()) {
	l.t.Helper()
	real, err := exec.LookPath("wg")
	if err != nil {
		l.t.Fatal(err)
	}
	shim := filepath.Join(l.work, name, "cant-list")
	if err := os.MkdirAll(shim, 0o755); err != nil {
		l.t.Fatal(err)
	}
	l.writeFile(filepath.Join(shim, "wg"), `#!/bin/sh
case "${1-} ${2-}" in
" " | "show " | "show all" | "show interfaces")
	echo "Unable to list interfaces: Permission denied" >&2
	exit 1
	;;
esac
exec `+real+` "$@"
`)
	if err := os.Chmod(filepath.Join(shim, "wg"), 0o755); err != nil {
		l.t.Fatal(err)
	}
	wrapper := l.nodes[name].run[0]
	was, err := os.ReadFile(wrapper)
	if err != nil {
		l.t.Fatal(err)
	}
	const last = "\nexec \"$@\"' "
	if strings.Count(string(was), last) != 1 {
		l.t.Fatalf("%s isn't the wrapper netnsNode writes:\n%s", wrapper, was)
	}
	with := strings.Replace(string(was), last, "\nPATH=\""+shim+":${PATH:-/usr/sbin:/usr/bin:/sbin:/bin}\"; export PATH"+last, 1)
	if err := os.WriteFile(wrapper, []byte(with), 0o755); err != nil {
		l.t.Fatal(err)
	}
	done := false
	undo = func() {
		if !done {
			done = true
			if err := os.WriteFile(wrapper, was, 0o755); err != nil {
				l.t.Error(err)
			}
		}
	}
	l.t.Cleanup(undo)
	return undo
}

// TestWgCantList is candidate B of the Ubuntu 26.04 notes with real
// WireGuard: a node whose wg can't list interfaces, with wglink's
// interface already running there. probe.sh dropped the error of
// "wg show all listen-port", so the node reported no WireGuard ports, and
// the plan took the interface's own port, which is in /proc/net/udp, for
// someone else's: "port 51820 is already in use on alpha (picked earlier;
// pin a different one with --port)". Now the plan names what failed on the
// node and reports no port clash.
func TestWgCantList(t *testing.T) {
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.wglink("connect", "alpha", "bravo", "--name", "lab")
	l.wglink("apply", "--yes")
	l.ping("bravo", l.addrs("lab")["alpha"])
	if out := l.wglink("plan"); !strings.Contains(out, "Everything is up to date.") {
		t.Fatalf("plan before:\n%s", out)
	}
	pub := strings.TrimSpace(l.mustOn("alpha", "wg", "show", "wg-lab", "public-key"))
	index := l.ifindex("alpha", "wg-lab")

	undo := l.cantList("alpha")
	if out, err := l.on("alpha", "wg", "show", "all", "listen-port"); err == nil || !strings.Contains(out, "Unable to list interfaces") {
		t.Fatalf("wg on alpha still lists interfaces (%v):\n%s", err, out)
	}
	if out, err := l.on("alpha", "wg", "show", "wg-lab", "listen-port"); err != nil {
		t.Fatalf("wg on alpha can't show wg-lab either (%v):\n%s", err, out)
	}

	const failed = `alpha: couldn't tell which UDP ports there belong to WireGuard interfaces, because "wg show all listen-port" failed`
	out, err := l.tryWglink("plan")
	if unreachable(out, "alpha") {
		t.Fatalf("plan couldn't reach alpha (%v):\n%s", err, out)
	}
	problems := planProblems(out)
	if err == nil || !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, failed) }) {
		t.Errorf("plan names no problem with wg on alpha (%v):\n%s", err, out)
	}
	if strings.Contains(out, "already in use") {
		t.Errorf("plan reports a port clash that isn't there:\n%s", out)
	}
	if out, err := l.tryWglink("apply", "--yes"); err == nil {
		t.Errorf("apply went ahead:\n%s", out)
	}
	if got := strings.TrimSpace(l.mustOn("alpha", "wg", "show", "wg-lab", "public-key")); got != pub || l.ifindex("alpha", "wg-lab") != index {
		t.Errorf("alpha's wg-lab changed: key %s (was %s), ifindex %s (was %s)", got, pub, l.ifindex("alpha", "wg-lab"), index)
	}
	l.ping("bravo", l.addrs("lab")["alpha"])

	// A plan that changes only bravo goes on, and says what it couldn't
	// check on alpha.
	out = l.wglink("plan", "--node", "bravo")
	if !strings.Contains(out, "Everything is up to date.") || !strings.Contains(out, failed) || strings.Contains(out, "already in use") {
		t.Errorf("plan --node bravo:\n%s", out)
	}

	undo()
	if out := l.wglink("plan"); !strings.Contains(out, "Everything is up to date.") || strings.Contains(out, "wg show all listen-port") {
		t.Errorf("plan once wg lists interfaces again:\n%s", out)
	}
}
