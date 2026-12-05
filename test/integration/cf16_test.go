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
//
// The write now collects wg-quick's output in a file and deletes it
// afterwards. wireguard-go kept that file as its output and wrote its log
// there for as long as the interface was up (Stage 2 sign-off: about 20 MiB
// a day with one peer and a keepalive of one second). So this also looks at
// what each wireguard-go has as its output.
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
	l.wireguardGoKeepsNoOutput("wg-chat", "alpha", "bravo")

	// A live change and a restart, then nothing but the files that stay.
	l.wglink("net", "set", "chat", "--keepalive", "25")
	l.wglink("apply", "--yes")
	l.wglink("ip", "chat", "alpha", ".40")
	l.wglink("apply", "--yes")
	// The restart started another wireguard-go.
	l.wireguardGoKeepsNoOutput("wg-chat", "alpha", "bravo")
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

// wireguardGoKeepsNoOutput checks the wireguard-go that runs iface on each
// of the nodes: its standard output and standard error must be /dev/null,
// not a file or a pipe of the script that started wg-quick. Where the
// kernel module isn't loaded even after wg-quick ran, there must be one to
// check.
func (l *lab) wireguardGoKeepsNoOutput(iface string, nodes ...string) {
	l.t.Helper()
	for _, name := range nodes {
		// As root: on a machine where the tests aren't root, they can't
		// read what a root process has open.
		out := l.root("sh", "-c", `
for pid in $(ip netns pids "$1"); do
	case "$(tr '\0' ' ' <"/proc/$pid/cmdline")" in
	*wireguard-go" $2 ")
		echo "pid $pid: stdout -> $(readlink "/proc/$pid/fd/1"), stderr -> $(readlink "/proc/$pid/fd/2")"
		;;
	esac
done`, "sh", "wgl-"+name, iface)
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if out == "" {
			if !kernelWireGuard() {
				l.t.Errorf("%s: no wireguard-go runs %s, and this machine has no kernel WireGuard", name, iface)
			}
			continue
		}
		for _, line := range lines {
			l.t.Logf("%s: wireguard-go %s", name, line)
			if !strings.HasSuffix(line, ": stdout -> /dev/null, stderr -> /dev/null") {
				l.t.Errorf("%s: the wireguard-go that runs %s keeps an output of the script that started it: %s", name, iface, line)
			}
		}
	}
}
