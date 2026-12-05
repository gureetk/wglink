//go:build integration

package integration

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/wgconf"
)

// TestRevertGaps checks, under this machine's real systemd, what the undo
// timer goes back to (CF-05): the last config that was confirmed, however
// many changes were tried since, and the interface and its unit as they
// were then, also when that was stopped and not enabled. And that wglink's
// restarts, with the timer's on top, don't run into systemd's limit on how
// often a unit may start.
func TestRevertGaps(t *testing.T) {
	if os.Getenv("WGLINK_INTEGRATION_HOST") != "1" {
		t.Skip("set WGLINK_INTEGRATION_HOST=1 to run: it adds wg-quick and timer units to this machine")
	}
	const (
		iface = "wgl-gaps"
		unit  = "wg-quick@" + iface + ".service"
		timer = "wglink-revert-" + iface + ".timer"
		dir   = "/etc/wireguard/"
	)
	ctx := context.Background()
	host := node.Node{Runner: runner.Local{Sudo: true}, Service: "systemd"}
	root := func(argv ...string) (string, error) {
		argv = append(sudo(), argv...)
		out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	cleanup := func() {
		root("systemctl", "stop", timer, "wglink-revert-"+iface+".service")
		root("systemctl", "reset-failed", timer, "wglink-revert-"+iface+".service", unit)
		root("systemctl", "disable", "--now", unit)
		root("ip", "link", "del", iface)
		root("sh", "-c", "rm -f "+dir+iface+".* "+dir+"."+iface+".*")
		root(removeDropIn(iface)...)
	}
	cleanup()
	t.Cleanup(cleanup)
	if _, _, err := host.EnsureKey(ctx, iface); err != nil {
		t.Fatal(err)
	}
	key, err := root("cat", dir+iface+".key")
	if err != nil || len(key) != 44 {
		t.Fatalf("reading the key of %s: %v", iface, err)
	}
	// What the node sent back, checked for the private key at the end.
	var seen strings.Builder
	t.Cleanup(func() {
		if strings.Contains(seen.String(), key) {
			t.Error("the private key leaked into what the node sent back")
		}
	})

	config := func(port uint16) []byte {
		return wgconf.Render(wgconf.Interface{Network: "gaps", Addresses: []netip.Prefix{netip.MustParsePrefix("198.18.9.1/24")}, ListenPort: port})
	}
	// write restarts the interface: each config has another port.
	write := func(port uint16, revert time.Duration) error {
		got, err := host.Write(ctx, node.Write{Iface: iface, Config: config(port), Mode: wgconf.Restart, Revert: revert})
		seen.Write(got)
		if err != nil {
			seen.WriteString(err.Error())
		}
		return err
	}
	mustWrite := func(t *testing.T, port uint16, revert time.Duration) {
		t.Helper()
		if err := write(port, revert); err != nil {
			t.Fatalf("writing port %d: %v", port, err)
		}
	}
	livePort := func() string {
		out, _ := root("wg", "show", iface, "listen-port")
		return out
	}
	// filePort is the listen port in a config file there, or "" if the
	// file is missing.
	filePort := func(name string) string {
		out, err := root("sed", "-n", "s/^ListenPort = //p", dir+name)
		if err != nil {
			return ""
		}
		return out
	}
	is := func(what string) string {
		out, _ := root("systemctl", what, unit)
		return out
	}
	linkUp := func() bool {
		_, err := root("ip", "link", "show", iface)
		return err == nil
	}
	pending := func(t *testing.T) node.Pending {
		t.Helper()
		f, err := host.Probe(ctx, []string{iface})
		if err != nil {
			t.Fatal(err)
		}
		i := f.Ifaces[iface]
		if i == nil {
			t.Fatalf("the probe doesn't list %s", iface)
		}
		return i.Pending
	}
	waitFor := func(t *testing.T, what string, ok func() bool) {
		t.Helper()
		for start := time.Now(); !ok(); time.Sleep(200 * time.Millisecond) {
			if time.Since(start) > 30*time.Second {
				journal, _ := root("journalctl", "-u", "wglink-revert-"+iface, "-u", unit, "--no-pager", "-n", "30")
				t.Fatalf("gave up waiting for %s\n%s", what, journal)
			}
		}
	}
	// settled checks that nothing of an unconfirmed change is left.
	settled := func(t *testing.T) {
		t.Helper()
		waitFor(t, "the timer's script to end", func() bool {
			_, err := root("test", "-e", dir+"."+iface+".revert")
			return err != nil
		})
		if out, _ := root("sh", "-c", "ls -A "+dir+" | grep -F "+iface); out != "" {
			for _, name := range strings.Fields(out) {
				switch name {
				case iface + ".conf", iface + ".conf.prev", iface + ".key":
				default:
					t.Errorf("%s is left behind", name)
				}
			}
		}
		if got := pending(t); got != node.NotPending {
			t.Errorf("the probe still reports a change that waits: %v", got)
		}
	}

	mustWrite(t, 51970, 0)
	if livePort() != "51970" || is("is-enabled") != "enabled" {
		t.Fatalf("after the first write: port %q, unit %s", livePort(), is("is-enabled"))
	}

	t.Run("two unconfirmed changes go back to the confirmed config", func(t *testing.T) {
		mustWrite(t, 51971, 20*time.Second)
		if got := pending(t); got != node.PendingArmed {
			t.Errorf("after the first change: pending %v, want armed", got)
		}
		// The second change starts the timer anew, and keeps the backup.
		mustWrite(t, 51972, 4*time.Second)
		if livePort() != "51972" || filePort(iface+".conf.revert") != "51970" || filePort(iface+".conf.prev") != "" {
			t.Errorf("after the second change: running on %q, backup %q, .prev %q", livePort(), filePort(iface+".conf.revert"), filePort(iface+".conf.prev"))
		}
		if got := pending(t); got != node.PendingArmed {
			t.Errorf("after the second change: pending %v, want armed", got)
		}
		waitFor(t, "the timer to put port 51970 back", func() bool { return livePort() == "51970" })
		if filePort(iface+".conf") != "51970" || is("is-active") != "active" || is("is-enabled") != "enabled" {
			t.Errorf("after the timer: config has port %q, unit %s and %s", filePort(iface+".conf"), is("is-active"), is("is-enabled"))
		}
		settled(t)

		// Confirmed after two tries: .prev is the last confirmed config.
		mustWrite(t, 51973, 20*time.Second)
		mustWrite(t, 51974, 20*time.Second)
		if err := host.Confirm(ctx, iface); err != nil {
			t.Fatal(err)
		}
		if livePort() != "51974" || filePort(iface+".conf.prev") != "51970" {
			t.Errorf("after the confirmation: running on %q, .prev %q", livePort(), filePort(iface+".conf.prev"))
		}
		settled(t)
		mustWrite(t, 51970, 0)
	})

	t.Run("a stopped interface is stopped again", func(t *testing.T) {
		if out, err := root("systemctl", "disable", "--now", unit); err != nil {
			t.Fatalf("stopping the unit: %v\n%s", err, out)
		}
		mustWrite(t, 51975, 4*time.Second)
		if livePort() != "51975" || is("is-enabled") != "enabled" {
			t.Fatalf("the change should start the interface: port %q, unit %s", livePort(), is("is-enabled"))
		}
		waitFor(t, "the timer to stop the interface", func() bool { return !linkUp() && filePort(iface+".conf") == "51970" })
		settled(t)
		if active, enabled := is("is-active"), is("is-enabled"); active == "active" || enabled != "disabled" {
			t.Errorf("after the timer the unit is %s and %s; it was stopped and disabled before the change", active, enabled)
		}
		mustWrite(t, 51970, 0)
		if livePort() != "51970" || is("is-enabled") != "enabled" {
			t.Fatalf("starting it again: port %q, unit %s", livePort(), is("is-enabled"))
		}
	})

	// systemd starts a unit 5 times in 10 seconds, unless the machine is
	// set up otherwise; the restart after that stops the unit and fails.
	t.Run("restarts past systemd's start limit", func(t *testing.T) {
		start := time.Now()
		for i := range 7 {
			port := uint16(51976 + i%2)
			mustWrite(t, port, 0)
			if livePort() != "51976" && livePort() != "51977" {
				t.Fatalf("restart %d left the interface on port %q, unit %s", i+1, livePort(), is("is-active"))
			}
		}
		if took := time.Since(start); took > 9*time.Second {
			t.Logf("7 restarts took %s, so they may not have reached the limit", took)
		}
		// The timer's restart comes on top of those.
		mustWrite(t, 51970, 0)
		mustWrite(t, 51978, 3*time.Second)
		waitFor(t, "the timer to put port 51970 back", func() bool { return livePort() == "51970" })
		settled(t)
		if is("is-active") != "active" {
			t.Errorf("after the timer the unit is %s", is("is-active"))
		}
	})

	t.Run("a config that doesn't load, tried twice", func(t *testing.T) {
		// A port that is taken: the interface can't come up on it.
		taken, err := net.ListenPacket("udp", ":51979")
		if err != nil {
			t.Skipf("can't take a UDP port: %v", err)
		}
		defer taken.Close()
		for try := 1; try <= 2; try++ {
			err := write(51979, 8*time.Second)
			var armed *node.ArmedError
			if err == nil || !errors.As(err, &armed) || !strings.Contains(err.Error(), "failed to start") {
				t.Fatalf("try %d: write = %v, want an ArmedError about the start", try, err)
			}
			if filePort(iface+".conf") != "51979" || filePort(iface+".conf.revert") != "51970" {
				t.Errorf("try %d: config has port %q, backup %q", try, filePort(iface+".conf"), filePort(iface+".conf.revert"))
			}
			if got := pending(t); got != node.PendingArmed {
				t.Errorf("try %d: pending %v, want armed", try, got)
			}
		}
		waitFor(t, "the timer to put port 51970 back", func() bool { return livePort() == "51970" })
		settled(t)
		if filePort(iface+".conf") != "51970" || is("is-active") != "active" {
			t.Errorf("after the timer: config has port %q, unit %s", filePort(iface+".conf"), is("is-active"))
		}
	})

	t.Run("a change whose timer is lost", func(t *testing.T) {
		mustWrite(t, 51971, 30*time.Second)
		// As a restart of the machine leaves it: the files, and no timer.
		if out, err := root("systemctl", "stop", timer); err != nil {
			t.Fatalf("stopping the timer: %v\n%s", err, out)
		}
		if got := pending(t); got != node.PendingStale {
			t.Errorf("pending %v, want stale", got)
		}
		// A write without a timer settles it.
		mustWrite(t, 51972, 0)
		settled(t)
		if livePort() != "51972" || filePort(iface+".conf.prev") != "51970" {
			t.Errorf("after the write: running on %q, .prev %q", livePort(), filePort(iface+".conf.prev"))
		}
	})
}

// slowWrites makes the exec node name slow to take the next config wglink
// writes there: the node's command holds the script back until release is
// called, and waiting returns once it does. Between the two a test has the
// time that passes between a plan and its writes when an apply's prompt is
// left open: wglink writes one node after another.
func (l *lab) slowWrites(name string) (waiting, release func()) {
	l.t.Helper()
	wrapper := l.nodes[name].run[0]
	plain, err := os.ReadFile(wrapper)
	if err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(wrapper+".real", plain, 0o755); err != nil {
		l.t.Fatal(err)
	}
	l.writeFile(wrapper+".hold", "")
	// A new file renamed into place: a shell may be reading the old one.
	const slow = `#!/bin/sh
# Stands in for node.sh in a test: while node.sh.hold is there, it holds
# back a script that writes a config.
script=$(mktemp) || exit 1
cat >"$script"
if [ -e "$0.hold" ] && grep -q '^WG_CONFIG=' "$script"; then
	: >"$0.held"
	while [ -e "$0.hold" ]; do sleep 0.1; done
fi
"$0.real" "$@" <"$script"
status=$?
rm -f "$script"
exit "$status"
`
	if err := os.WriteFile(wrapper+".slow", []byte(slow), 0o755); err != nil {
		l.t.Fatal(err)
	}
	if err := os.Rename(wrapper+".slow", wrapper); err != nil {
		l.t.Fatal(err)
	}
	release = func() { os.Remove(wrapper + ".hold") }
	l.t.Cleanup(release)
	waiting = func() {
		l.t.Helper()
		for start := time.Now(); ; time.Sleep(50 * time.Millisecond) {
			if _, err := os.Stat(wrapper + ".held"); err == nil {
				return
			}
			if time.Since(start) > time.Minute {
				l.t.Fatalf("wglink wrote no config to %s", name)
			}
		}
	}
	return waiting, release
}

// startWglink starts wglink on the lab's inventory without waiting for it.
// The function it returns waits, and returns what wglink printed.
func (l *lab) startWglink(args ...string) (wait func() (string, error)) {
	l.t.Helper()
	l.collectKeys()
	cmd := exec.Command(bin, append([]string{"--dir", l.dir}, args...)...)
	cmd.Env = append(os.Environ(), *l.env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	return func() (string, error) {
		err := cmd.Wait()
		l.seen.Write(out.Bytes())
		l.collectKeys()
		return out.String(), err
	}
}

// TestConfigChangedAfterPlan: with the real tools, wglink doesn't load a
// config live over one that changed on the node after the plan was made
// (CF-05). A live load sets peers and keys, not the MTU or the addresses.
// Here bravo's admin gives its interface another MTU while an apply is on
// its way: before, that apply put wglink's file, without the MTU, over the
// admin's, the link kept the MTU, and the next plan found nothing to do.
// The node's own timer makes the same case when it undoes a change between
// a plan and its apply; TestSSHSystemd has that one, where systemd runs.
func TestConfigChangedAfterPlan(t *testing.T) {
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.wglink("connect", "alpha", "bravo", "--name", "lab")
	l.wglink("apply", "--yes")
	addrs := l.addrs("lab")
	l.pingAll([]string{"alpha", "bravo"}, addrs)
	mtu := func() string { return strings.TrimSpace(l.mustOn("bravo", "cat", "/sys/class/net/wg-lab/mtu")) }
	auto := mtu()

	// A live change for both. alpha is written first and is slow, so
	// bravo's write comes a while after the plan.
	l.wglink("net", "set", "lab", "--keepalive", "25")
	waiting, release := l.slowWrites("alpha")
	wait := l.startWglink("apply", "--yes")
	waiting()
	l.mustOn("bravo", "sh", "-c", `sed -i 's/^ListenPort = /MTU = 1300\nListenPort = /' /etc/wireguard/wg-lab.conf && wg-quick down wg-lab && wg-quick up wg-lab`)
	if mtu() != "1300" {
		t.Fatalf("the edit by hand didn't take: MTU %s", mtu())
	}
	release()
	out, err := wait()
	if err == nil || !strings.Contains(out, "alpha: updated live wg-lab") || !strings.Contains(out, "writing wg-lab on bravo") ||
		!strings.Contains(out, "wg-lab.conf changed on this node after wglink planned this change") {
		t.Errorf("apply with bravo edited after the plan: %v\n%s", err, out)
	}
	// bravo is as its admin left it, in the file and on the link.
	if conf := l.nodeFile("bravo", "wg-lab.conf"); !strings.Contains(conf, "MTU = 1300") || strings.Contains(conf, "PersistentKeepalive") || mtu() != "1300" {
		t.Errorf("bravo after the refused write: link MTU %s, config:\n%s", mtu(), keyLine.ReplaceAllString(conf, "(a key)"))
	}

	// The next plan starts from what is there, and its apply makes the
	// file and the link agree again.
	if plan := l.wglink("plan"); !strings.Contains(plan, "edited on the node since the last apply") || !strings.Contains(plan, "(restart)") {
		t.Errorf("plan after the refused write:\n%s", plan)
	}
	if out := l.wglink("apply", "--yes"); !strings.Contains(out, "bravo: restarted wg-lab") {
		t.Errorf("the next apply:\n%s", out)
	}
	if conf := l.nodeFile("bravo", "wg-lab.conf"); strings.Contains(conf, "MTU") || !strings.Contains(conf, "PersistentKeepalive = 25") || mtu() != auto {
		t.Errorf("bravo after the next apply: link MTU %s, want %s; config:\n%s", mtu(), auto, keyLine.ReplaceAllString(conf, "(a key)"))
	}
	if plan := l.wglink("plan"); !strings.Contains(plan, "Everything is up to date.") {
		t.Errorf("plan at the end:\n%s", plan)
	}
	l.pingAll([]string{"alpha", "bravo"}, addrs)
}
