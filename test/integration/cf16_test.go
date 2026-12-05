//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestChattyWireguardGo applies to nodes where wg-quick starts
// wireguard-go and LOG_LEVEL is set, so that wireguard-go keeps the output
// it was started with. A write read wg-quick's errors through a pipe then,
// and waited for as long as wireguard-go ran (Stage 1 sign-off; CF-16's
// PR). Nodes with the kernel module don't start wireguard-go, so there
// this only checks that an apply leaves no file on its way behind.
func TestChattyWireguardGo(t *testing.T) {
	l := newLab(t)
	*l.env = append(*l.env, "LOG_LEVEL=verbose")
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.wglink("connect", "alpha", "bravo", "--name", "chat")

	type result struct {
		out string
		err error
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		out, err := l.tryWglink("apply", "--yes")
		done <- result{out, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("apply: %v\n%s", r.err, r.out)
		}
	case <-time.After(90 * time.Second):
		t.Fatal("apply didn't come back within 90 s")
	}
	t.Logf("apply took %s (kernel WireGuard: %v)", time.Since(start).Round(time.Millisecond), kernelWireGuard())
	l.pingAll([]string{"alpha", "bravo"}, l.addrs("chat"))

	// A live change and a restart, then nothing but the files that stay.
	l.wglink("net", "set", "chat", "--keepalive", "25")
	l.wglink("apply", "--yes")
	l.wglink("ip", "chat", "alpha", ".40")
	l.wglink("apply", "--yes")
	for _, name := range []string{"alpha", "bravo"} {
		entries, err := os.ReadDir(l.nodes[name].wgDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, en := range entries {
			switch en.Name() {
			case "wg-chat.conf", "wg-chat.conf.prev", "wg-chat.key":
			default:
				t.Errorf("%s on %s is left behind", en.Name(), name)
			}
		}
		for _, f := range []string{"wg-chat.conf", "wg-chat.conf.prev", "wg-chat.key"} {
			fi, err := os.Stat(filepath.Join(l.nodes[name].wgDir, f))
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("%s on %s: %v %v", f, name, fi, err)
			}
		}
	}
	if out := l.wglink("plan"); !strings.Contains(out, "Everything is up to date.") {
		t.Errorf("plan:\n%s", out)
	}
}
