//go:build integration

package integration

import (
	"os"
	"strings"
	"testing"
	"time"
)

// TestSSHSystemd drives this machine as an SSH node with its real systemd:
// apply arms the undo timer, then confirms each change over a new SSH
// connection; a change it can't confirm that way is undone by the timer.
// It adds a wg-quick unit and timers to this machine, so it runs only with
// WGLINK_INTEGRATION_HOST=1 (in CI), where systemd is PID 1.
func TestSSHSystemd(t *testing.T) {
	if os.Getenv("WGLINK_INTEGRATION_HOST") != "1" {
		t.Skip("set WGLINK_INTEGRATION_HOST=1 to run: it adds wg-quick and timer units to this machine")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		t.Skip("systemd is not running this machine")
	}
	const iface = "wg-sys"
	l := newLab(t)
	l.addExecNode("alpha", 1)
	sshd, _ := l.addSSHHostNode("host", iface)
	l.wglink("connect", "alpha", "host", "--name", "sys", "--keepalive", "25")

	// applied checks a change reached the host and was confirmed there: the
	// unit runs, and the undo timer and its files are gone.
	applied := func(t *testing.T) {
		t.Helper()
		l := l.in(t)
		if out, _ := l.tryRoot("systemctl", "is-active", "wg-quick@"+iface); strings.TrimSpace(out) != "active" {
			t.Errorf("wg-quick@%s is %s", iface, out)
		}
		if out, _ := l.tryRoot("systemctl", "is-enabled", "wg-quick@"+iface); strings.TrimSpace(out) != "enabled" {
			t.Errorf("wg-quick@%s is %s", iface, out)
		}
		if out, _ := l.tryRoot("systemctl", "is-active", "wglink-revert-"+iface+".timer"); strings.TrimSpace(out) == "active" {
			t.Error("the undo timer is still armed after apply")
		}
		for _, f := range []string{"." + iface + ".revert", iface + ".conf.revert", "." + iface + ".pending", "." + iface + ".rearming", "." + iface + ".confirming"} {
			if _, err := l.tryRoot("test", "-e", "/etc/wireguard/"+f); err == nil {
				t.Errorf("%s was left behind", f)
			}
		}
	}
	// apply applies and checks that the host's changes were confirmed over
	// connections of their own, not the shared one the rest used.
	apply := func(t *testing.T, want string) {
		t.Helper()
		l := l.in(t)
		l.wglink("plan") // opens the shared connection
		before := sshd.logins()
		out := l.wglink("apply", "--yes")
		if !strings.Contains(out, want) {
			t.Errorf("apply lacks %q:\n%s", want, out)
		}
		if sshd.logins() == before {
			t.Errorf("apply confirmed without a new connection:\n%s", sshd.log())
		}
		applied(t)
	}
	keepalive := func(t *testing.T) string {
		t.Helper()
		return strings.TrimSpace(l.in(t).mustOn("host", "wg", "show", iface, "persistent-keepalive"))
	}

	apply(t, "host: created "+iface)
	addrs := l.addrs("sys")
	l.pingAll([]string{"alpha", "host"}, addrs)

	t.Run("a live change is confirmed", func(t *testing.T) {
		l := l.in(t)
		before := l.ifindex("host", iface)
		l.wglink("net", "set", "sys", "--keepalive", "30")
		apply(t, "host: updated live "+iface)
		if got := keepalive(t); !strings.HasSuffix(got, "\t30") {
			t.Errorf("keepalive on the host: %q", got)
		}
		if after := l.ifindex("host", iface); after != before {
			t.Errorf("the host's interface was recreated (%s, then %s)", before, after)
		}
		l.pingAll([]string{"alpha", "host"}, addrs)
	})

	t.Run("a restart is confirmed", func(t *testing.T) {
		l := l.in(t)
		l.wglink("ip", "sys", "host", ".50")
		apply(t, "host: restarted "+iface)
		addrs = l.addrs("sys")
		if addrs["host"] != "10.99.0.50" {
			t.Fatalf("host = %s", addrs["host"])
		}
		l.pingAll([]string{"alpha", "host"}, addrs)
	})

	t.Run("a change that can't be confirmed is undone", func(t *testing.T) {
		l := l.in(t)
		l.wglink("net", "set", "sys", "--keepalive", "35")
		// The plan leaves ssh's shared connection open; with the listener
		// gone, apply still writes over it, but the confirmation needs a
		// new connection and fails.
		l.wglink("plan")
		sshd.stopListening(l)
		out, err := l.tryWglink("apply", "--yes")
		if err == nil || !strings.Contains(out, "couldn't confirm the change to "+iface+" on host") {
			t.Fatalf("apply without a way back in: %v\n%s", err, out)
		}
		if got := keepalive(t); !strings.HasSuffix(got, "\t35") {
			t.Errorf("the change wasn't made: keepalive %q", got)
		}
		// The timer fires a minute after the write.
		for start := time.Now(); ; time.Sleep(2 * time.Second) {
			_, err := l.tryRoot("test", "-e", "/etc/wireguard/."+iface+".revert")
			if err != nil && strings.HasSuffix(keepalive(t), "\t30") {
				break
			}
			if time.Since(start) > 100*time.Second {
				out, _ := l.tryRoot("journalctl", "-u", "wglink-revert-"+iface, "--no-pager", "-n", "20")
				t.Fatalf("the change wasn't undone: keepalive %q\n%s", keepalive(t), out)
			}
		}
		if conf := l.nodeFile("host", iface+".conf"); !strings.Contains(conf, "PersistentKeepalive = 30") {
			t.Errorf("config after the undo:\n%s", keyLine.ReplaceAllString(conf, "(a key)"))
		}
		l.pingAll([]string{"alpha", "host"}, addrs)

		// Once wglink can get in again, apply makes the change for good.
		sshd.start(l)
		if plan := l.wglink("plan"); !strings.Contains(plan, "host") || strings.Contains(plan, "Everything is up to date.") {
			t.Errorf("plan after the undo:\n%s", plan)
		}
		apply(t, "host: updated live "+iface)
		if got := keepalive(t); !strings.HasSuffix(got, "\t35") {
			t.Errorf("keepalive: %q", got)
		}
		if plan := l.wglink("plan"); !strings.Contains(plan, "Everything is up to date.") {
			t.Errorf("plan:\n%s", plan)
		}
	})

	// CF-05: a confirmation that failed, and wglink is back inside the
	// minute. The host holds the new config, so comparing configs finds
	// nothing to do; before, plan said "up to date", and the timer went on
	// to undo a change that apply had meanwhile recorded as applied.
	t.Run("a change that waits is settled by the next apply", func(t *testing.T) {
		l := l.in(t)
		l.wglink("net", "set", "sys", "--keepalive", "40")
		l.wglink("plan")
		sshd.stopListening(l)
		out, err := l.tryWglink("apply", "--yes")
		if err == nil || !strings.Contains(out, "couldn't confirm the change to "+iface+" on host") {
			t.Fatalf("apply without a way back in: %v\n%s", err, out)
		}
		sshd.start(l)
		if got := keepalive(t); !strings.HasSuffix(got, "\t40") {
			t.Fatalf("the change wasn't made: keepalive %q", got)
		}
		if out, _ := l.tryRoot("systemctl", "is-active", "wglink-revert-"+iface+".timer"); strings.TrimSpace(out) != "active" {
			t.Fatalf("the undo timer is %s after the failed confirmation", out)
		}
		plan := l.wglink("plan")
		for _, want := range []string{
			"settle a change that wasn't confirmed",
			"host: an earlier apply changed " + iface + " there and couldn't confirm it; host undoes that change when its timer runs out",
		} {
			if !strings.Contains(plan, want) {
				t.Errorf("plan inside the minute lacks %q:\n%s", want, plan)
			}
		}
		if strings.Contains(plan, "Everything is up to date.") || strings.Contains(plan, "edited on the node") {
			t.Errorf("plan inside the minute:\n%s", plan)
		}
		// This apply confirms, and checks that no timer is left.
		apply(t, "host: updated live "+iface)
		if got := keepalive(t); !strings.HasSuffix(got, "\t40") {
			t.Errorf("keepalive after the apply: %q", got)
		}
		if prev := l.nodeFile("host", iface+".conf.prev"); !strings.Contains(prev, "PersistentKeepalive = 35") {
			t.Errorf(".prev is not the config before the change:\n%s", prev)
		}
		if plan := l.wglink("plan"); !strings.Contains(plan, "Everything is up to date.") || strings.Contains(plan, "couldn't confirm") {
			t.Errorf("plan after the apply:\n%s", plan)
		}
		l.pingAll([]string{"alpha", "host"}, addrs)
	})

	// CF-05: the host's timer runs out between a plan and that plan's
	// write to the host, as when an apply's prompt is left open past the
	// minute. The plan found the unconfirmed config, with its new MTU, and
	// planned a live write to settle it; by the time of the write the host
	// is back on the old config and the old MTU. Before, wglink wrote the
	// new config over the restored one and loaded it with "wg syncconf",
	// which sets no MTU, and the next plan said everything was up to date.
	t.Run("the timer runs out between plan and apply", func(t *testing.T) {
		l := l.in(t)
		mtu := func() string {
			out, _ := l.on("host", "cat", "/sys/class/net/"+iface+"/mtu")
			return strings.TrimSpace(out)
		}
		auto := mtu()
		l.wglink("net", "set", "sys", "--mtu", "1380")
		l.wglink("plan")
		sshd.stopListening(l)
		out, err := l.tryWglink("apply", "--yes")
		if err == nil || !strings.Contains(out, "couldn't confirm the change to "+iface+" on host") {
			t.Fatalf("apply without a way back in: %v\n%s", err, out)
		}
		sshd.start(l)
		if auto == "1380" || mtu() != "1380" {
			t.Fatalf("the change wasn't made: MTU %s, and %s before", mtu(), auto)
		}
		// Inside the minute, an apply with a live change on top. Its plan
		// finds the host on the new config. alpha is written first, and
		// takes until the host's timer has run out.
		l.wglink("net", "set", "sys", "--keepalive", "45")
		waiting, release := l.slowWrites("alpha")
		wait := l.startWglink("apply", "--yes")
		waiting()
		for start := time.Now(); ; time.Sleep(2 * time.Second) {
			_, err := l.tryRoot("test", "-e", "/etc/wireguard/."+iface+".revert")
			if err != nil && mtu() == auto {
				break
			}
			if time.Since(start) > 100*time.Second {
				journal, _ := l.tryRoot("journalctl", "-u", "wglink-revert-"+iface, "--no-pager", "-n", "20")
				t.Fatalf("the change wasn't undone: MTU %s\n%s", mtu(), journal)
			}
		}
		release()
		out, err = wait()
		for _, want := range []string{
			"settle a change that wasn't confirmed",
			"alpha: updated live " + iface,
			"writing " + iface + " on host",
			iface + ".conf changed on this node after wglink planned this change",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("the apply after the timer ran out lacks %q:\n%s", want, out)
			}
		}
		if err == nil {
			t.Errorf("the apply after the timer ran out didn't fail:\n%s", out)
		}
		// The host is on the config the timer put back, file and link.
		if conf := l.nodeFile("host", iface+".conf"); strings.Contains(conf, "MTU") || strings.Contains(conf, "PersistentKeepalive = 45") || mtu() != auto {
			t.Errorf("the host after the refused write: link MTU %s, want %s; config:\n%s", mtu(), auto, keyLine.ReplaceAllString(conf, "(a key)"))
		}
		// Planned from what is there now, the change is a restart.
		if plan := l.wglink("plan"); !strings.Contains(plan, "(restart)") || strings.Contains(plan, "couldn't confirm") {
			t.Errorf("plan after the refused write:\n%s", plan)
		}
		apply(t, "host: restarted "+iface)
		if got := keepalive(t); mtu() != "1380" || !strings.HasSuffix(got, "\t45") {
			t.Errorf("after the next apply: MTU %s, keepalive %q", mtu(), got)
		}
		if plan := l.wglink("plan"); !strings.Contains(plan, "Everything is up to date.") {
			t.Errorf("plan at the end:\n%s", plan)
		}
		l.pingAll([]string{"alpha", "host"}, addrs)
	})

	t.Run("removing the network removes the unit", func(t *testing.T) {
		l := l.in(t)
		l.wglink("net", "rm", "sys")
		l.wglink("apply", "--yes")
		if out, _ := l.tryRoot("systemctl", "is-enabled", "wg-quick@"+iface); strings.TrimSpace(out) == "enabled" {
			t.Errorf("wg-quick@%s is still enabled", iface)
		}
		if _, err := l.tryRoot("ip", "link", "show", iface); err == nil {
			t.Errorf("%s is still there", iface)
		}
		if out, err := l.tryRoot("sh", "-c", "ls -A /etc/wireguard | grep -F "+iface); err == nil {
			t.Errorf("files left behind:\n%s", out)
		}
	})
}
