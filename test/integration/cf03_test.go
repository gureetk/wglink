//go:build integration

package integration

import (
	"crypto/rand"
	"os"
	"strings"
	"testing"
	"time"
)

// TestAdoptFailedStartJournal (CF-03, sign-off stage 1b change 3) runs
// under this machine's real systemd. A config wglink didn't write, with a
// hook that holds a token, runs as wg-quick@IFACE, so wg-quick wrote
// "[#] HOOK" to the unit's journal. apply --adopt replaces the config, and
// the new start fails: a drop-in of the test's own makes it fail. wglink
// reports that start's journal lines, and nothing of the earlier start.
// Before, write.sh sent the unit's last 15 journal lines, whatever start
// they belonged to.
func TestAdoptFailedStartJournal(t *testing.T) {
	if os.Getenv("WGLINK_INTEGRATION_HOST") != "1" {
		t.Skip("set WGLINK_INTEGRATION_HOST=1 to run: it adds a wg-quick unit and a drop-in for it to this machine")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		t.Skip("systemd is not running this machine")
	}
	const iface = "wg-adopt"
	const unit = "wg-quick@" + iface + ".service"
	const failDropIn = "/etc/systemd/system/" + unit + ".d/zz-wglink-test-fail.conf"
	const failLine = "wglink-test: this start fails"
	tok := "hook-token-" + rand.Text()

	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addHostNode("host", iface)
	t.Cleanup(func() {
		l.tryRoot("sh", "-c", `rm -f "$1"; rmdir "${1%/*}" 2>/dev/null; systemctl daemon-reload; systemctl reset-failed "$2"`, "sh", failDropIn, unit)
	})
	l.wglink("connect", "alpha", "host", "--name", "adopt")

	// The admin's own tunnel, started by systemd, with a hook wg-quick
	// echoes to the journal.
	l.root("sh", "-c", `umask 077; printf '[Interface]\nPrivateKey = %s\nAddress = 198.18.20.1/24\nListenPort = 51995\nPostUp = true %s\n' "$(wg genkey)" "$2" >"$1"`,
		"sh", "/etc/wireguard/"+iface+".conf", tok)
	l.root("systemctl", "start", unit)
	journal := func() string {
		out, _ := l.tryRoot("journalctl", "--no-pager", "-u", unit, "-n", "15")
		return out
	}
	for start := time.Now(); !strings.Contains(journal(), tok); time.Sleep(200 * time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatalf("the hook isn't in %s's journal:\n%s", unit, journal())
		}
	}

	// Every start from now on fails.
	l.root("sh", "-c", `mkdir -p "${1%/*}" && printf '[Service]\nExecStartPre=/bin/sh -c "echo %s >&2; exit 1"\n' "$2" >"$1" && systemctl daemon-reload`,
		"sh", failDropIn, failLine)
	out, err := l.tryWglink("apply", "--adopt", "--yes")
	if err == nil {
		t.Fatalf("apply --adopt succeeded though %s can't start:\n%s", unit, out)
	}
	t.Logf("apply --adopt:\n%s", out)
	// What write.sh sent before: the unit's last 15 lines.
	t.Logf("the old token is among the unit's last 15 journal lines: %v", strings.Contains(journal(), tok))
	if strings.Contains(out, tok) {
		t.Errorf("the hook of the config wglink replaced reached wglink's output")
	}
	for _, want := range []string{unit + " failed to start", failLine} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q", want)
		}
	}
}
