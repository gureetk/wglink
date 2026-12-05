//go:build integration

package integration

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/wgconf"
)

// TestConfirmAgainstRevertTimer runs confirm against the revert timer under
// this machine's real systemd, at the moments where the two used to go
// wrong (CF-06; Stage 0.2 of the hardening plan reproduced both outcomes
// this way). The window is a fraction of a millisecond wide, so each case
// holds it open: the start of the timer's service is kept in systemd's
// queue or in its start-up, or the timer's script is made to wait.
//
// Whatever the order, confirm and the node must agree: either confirm
// succeeds and the change stays, with the interface up and its unit
// enabled, or confirm fails and the old config is back and loaded.
func TestConfirmAgainstRevertTimer(t *testing.T) {
	if os.Getenv("WGLINK_INTEGRATION_HOST") != "1" {
		t.Skip("set WGLINK_INTEGRATION_HOST=1 to run: it adds wg-quick and timer units to this machine")
	}
	const (
		iface   = "wgl-race"
		service = "wglink-revert-" + iface + ".service"
		gate    = "wgl-race-gate.service"
		dir     = "/etc/wireguard/"
		oldPort = "51980"
		newPort = "51981"
	)
	ctx := context.Background()
	root := func(argv ...string) (string, error) {
		argv = append(sudo(), argv...)
		out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	cleanup := func() {
		root("systemctl", "stop", "wglink-revert-"+iface+".timer", service, gate)
		root("systemctl", "reset-failed", "wglink-revert-"+iface+".timer", service, gate)
		root("systemctl", "disable", "--now", "wg-quick@"+iface)
		root("sh", "-c", "rm -f "+dir+iface+".* "+dir+"."+iface+".*")
		root(removeDropIn(iface)...)
	}
	cleanup()
	t.Cleanup(cleanup)

	// Tools that stand in front of the real ones for single calls, as the
	// experiment's did. A script run through with() finds them first.
	tools := t.TempDir()
	if err := os.Chmod(tools, 0o755); err != nil {
		t.Fatal(err)
	}
	real := func(name string) string {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		return path
	}
	tool := func(set, name, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(tools, set), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tools, set, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// queue: the timer's service starts only after the gate unit has, so
	// while the gate is starting, the service's start waits in the queue.
	tool("queue", "systemd-run", `exec `+real("systemd-run")+` --property=After=`+gate+` "$@"`)
	// startup: the service spends 5 seconds starting before its script runs.
	tool("startup", "systemd-run", `exec `+real("systemd-run")+` "--property=ExecStartPre=/bin/sleep 5" "$@"`)
	// blind: systemd tells confirm nothing about the timer's service, so
	// only the rename of the pending file decides.
	tool("blind", "systemctl", `case "$1 $2 $3" in "show -p ActiveState") exit 0 ;; esac
exec `+real("systemctl")+` "$@"`)
	host := node.Node{Runner: runner.Local{Sudo: true}, Service: "systemd"}
	with := func(set string) node.Node {
		prefix := append(sudo(), "env", "PATH="+filepath.Join(tools, set)+":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
		return node.Node{Runner: runner.Exec{Prefix: prefix}, Service: "systemd"}
	}

	config := func(port string) []byte {
		p, _ := netip.ParseAddrPort("127.0.0.1:" + port)
		return wgconf.Render(wgconf.Interface{Network: "race", Addresses: []netip.Prefix{netip.MustParsePrefix("198.18.8.1/24")}, ListenPort: p.Port()})
	}
	show := func(unit, property string) string {
		out, _ := root("systemctl", "show", "-p", property, "--value", unit)
		return out
	}
	livePort := func() string {
		out, _ := root("wg", "show", iface, "listen-port")
		return out
	}
	filePort := func() string {
		out, _ := root("sed", "-n", "s/^ListenPort = //p", dir+iface+".conf")
		return out
	}
	waitFor := func(t *testing.T, what string, ok func() bool) {
		t.Helper()
		for start := time.Now(); !ok(); time.Sleep(100 * time.Millisecond) {
			if time.Since(start) > 30*time.Second {
				t.Fatalf("gave up waiting for %s", what)
			}
		}
	}
	finished := func() bool { return show(service, "ActiveState") == "inactive" && show(service, "Job") == "" }
	// state checks that the node is wholly in one of the two states.
	state := func(t *testing.T, port string) {
		t.Helper()
		if live, file := livePort(), filePort(); live != port || file != port {
			t.Errorf("listen port: %s live, %s in the config; want %s", live, file, port)
		}
		enabled, _ := root("systemctl", "is-enabled", "wg-quick@"+iface)
		active, _ := root("systemctl", "is-active", "wg-quick@"+iface)
		if enabled != "enabled" || active != "active" {
			t.Errorf("wg-quick@%s is %s and %s", iface, enabled, active)
		}
		// Nothing of the change's bookkeeping is left once it is settled.
		files, _ := root("sh", "-c", "cd "+dir+" && ls -A | grep -F "+iface)
		for _, name := range strings.Fields(files) {
			if name != iface+".conf" && name != iface+".conf.prev" && name != iface+".key" {
				t.Errorf("%s%s is left behind", dir, name)
			}
		}
	}

	if _, _, err := host.EnsureKey(ctx, iface); err != nil {
		t.Fatal(err)
	}
	// arm puts the old config in place, confirmed, then writes the change
	// with a 3 second timer through the given tools.
	arm := func(t *testing.T, set string) {
		t.Helper()
		waitFor(t, "the last case's timer to finish", finished)
		root("systemctl", "reset-failed", "wg-quick@"+iface) // restarts in a row meet the unit's start limit
		if _, err := host.Write(ctx, node.Write{Iface: iface, Config: config(oldPort), Mode: wgconf.Live}); err != nil {
			t.Fatal(err)
		}
		state(t, oldPort)
		n := host
		if set != "" {
			n = with(set)
		}
		if _, err := n.Write(ctx, node.Write{Iface: iface, Config: config(newPort), Mode: wgconf.Live, Revert: 3 * time.Second}); err != nil {
			t.Fatal(err)
		}
		if got := livePort(); got != newPort {
			t.Fatalf("listen port after the change: %s", got)
		}
	}
	refused := func(t *testing.T, err error, how string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), how) {
			t.Errorf("confirm: %v; want an error with %q", err, how)
		}
		waitFor(t, "the timer to undo the change", func() bool { return finished() && livePort() == oldPort })
		state(t, oldPort)
	}

	t.Run("the timer's service is queued", func(t *testing.T) {
		arm(t, "queue")
		if out, err := root("systemd-run", "--quiet", "--collect", "--no-block", "--unit="+gate, "--service-type=oneshot", "/bin/sleep", "8"); err != nil {
			t.Fatalf("starting the gate: %v\n%s", err, out)
		}
		waitFor(t, "the timer to run out", func() bool { return show(service, "Job") != "" })
		if got := show(service, "ActiveState"); got != "inactive" {
			t.Logf("the queued service is %s", got)
		}
		refused(t, host.Confirm(ctx, iface), "already undoing the change")
	})

	t.Run("the timer's service is starting", func(t *testing.T) {
		arm(t, "startup")
		waitFor(t, "the timer to run out", func() bool { return show(service, "ActiveState") == "activating" })
		refused(t, host.Confirm(ctx, iface), "already undoing the change")
	})

	// The next two take systemd's answer away from confirm, so that the
	// script and confirm meet at the pending file alone.
	t.Run("the script has started when confirm takes the change", func(t *testing.T) {
		arm(t, "")
		// The shell has the script open and waits before its first step.
		if out, err := root("sed", "-i", "1a sleep 6", dir+"."+iface+".revert"); err != nil {
			t.Fatalf("slowing the script: %v\n%s", err, out)
		}
		waitFor(t, "the timer's script to start", func() bool { return show(service, "ActiveState") == "active" })
		time.Sleep(time.Second)
		if err := with("blind").Confirm(ctx, iface); err != nil {
			t.Errorf("confirm, before the script did anything: %v", err)
		}
		waitFor(t, "the timer's script to end", finished)
		state(t, newPort)
	})

	t.Run("the script has taken the change when confirm runs", func(t *testing.T) {
		arm(t, "")
		// The script waits right after it has renamed the pending file.
		if out, err := root("sed", "-i", "/^mv -f -- '."+iface+".pending'/a sleep 6", dir+"."+iface+".revert"); err != nil {
			t.Fatalf("slowing the script: %v\n%s", err, out)
		}
		waitFor(t, "the timer's script to take the change", func() bool {
			_, err := root("test", "-e", dir+"."+iface+".reverting")
			return err == nil
		})
		refused(t, with("blind").Confirm(ctx, iface), "already undid the change")
	})
}
