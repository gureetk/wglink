//go:build integration

package integration

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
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
// CI's runners have the module, so no CI job runs the wireguard-go side:
// only a run on a machine without the module shows the hang, or the file
// that wireguard-go kept. There the test fails if it finds no
// wireguard-go to look at.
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

// TestCutOffWithRealTools cuts the script that writes a config off with a
// signal, on a node with the real wg, wg-quick and ip, at each moment it
// has a file with keys beside the config: the stripped copies while
// "wg-quick strip" and "wg syncconf" run, and what wg-quick prints while it
// takes the interface down and brings it up. After each cut nothing but
// the files that stay may be there, and the next apply finishes the
// change. The fakes cut scripts at the same moments, under each shell
// (TestCutOffScriptsLeaveNoKeys); this is the node's own sh with the tools
// the fakes stand in for.
func TestCutOffWithRealTools(t *testing.T) {
	// Under nohup the tests run with SIGHUP ignored, and so would every
	// program they start: the script couldn't trap it. A signal Go has a
	// handler for is back at its default in what Go starts.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.wglink("connect", "alpha", "bravo", "--name", "cut", "--psk")
	l.wglink("apply", "--yes")
	cutAt := l.cutsScripts("alpha")
	stays := func(l *lab, when string) {
		l.t.Helper()
		entries, err := os.ReadDir(l.nodes["alpha"].wgDir)
		if err != nil {
			l.t.Fatal(err)
		}
		for _, en := range entries {
			switch en.Name() {
			case "wg-cut.conf", "wg-cut.conf.prev", "wg-cut.key", "wg-cut.psk.bravo":
			default:
				l.t.Errorf("%s: %s is left behind", when, en.Name())
			}
		}
	}
	n := 0
	for _, c := range []struct {
		change, at string
		// The tool that is cut is the one that loads the change, or takes
		// the interface down, which the next plan sees.
		loads bool
	}{
		// Here the config is in place and nothing has loaded it. These
		// nodes have no systemd, so no timer and no pending change, and
		// the next plan compares the config file, which has the change:
		// it finds nothing to do, and the interface keeps the setting it
		// ran with until something restarts it. So this case checks the
		// files only.
		{"live", "wg-quick strip", false},
		{"live", "wg syncconf", true},
		{"restart", "wg-quick down", true},
		{"restart", "wg-quick up", true},
	} {
		for _, sig := range []string{"HUP", "TERM"} {
			t.Run(c.at+"/"+sig, func(t *testing.T) {
				l := l.in(t)
				n++
				keepalive, mtu := fmt.Sprint(20+n), fmt.Sprint(1380+n)
				if c.change == "live" {
					l.wglink("net", "set", "cut", "--keepalive", keepalive)
				} else {
					l.wglink("net", "set", "cut", "--mtu", mtu)
				}
				wasCut := cutAt(c.at, sig)
				out, err := l.tryWglink("apply", "--yes", "--node", "alpha")
				if !wasCut() {
					t.Fatalf("the script didn't get to %q:\n%s", c.at, out)
				}
				if err == nil {
					t.Errorf("an apply whose script was cut off reported success:\n%s", out)
				}
				stays(l, "after the cut")

				l.wglink("apply", "--yes")
				stays(l, "after the next apply")
				if out := l.wglink("plan"); !strings.Contains(out, "Everything is up to date.") {
					t.Errorf("plan after the next apply:\n%s", out)
				}
				switch {
				case !c.loads:
				case c.change == "live":
					if out, err := l.on("alpha", "wg", "show", "wg-cut", "persistent-keepalive"); err != nil || !strings.HasSuffix(strings.TrimSpace(out), "\t"+keepalive) {
						t.Errorf("the keepalive wg-cut runs with on alpha, want %s: %v\n%s", keepalive, err, out)
					}
				default:
					if out, err := l.on("alpha", "cat", "/sys/class/net/wg-cut/mtu"); err != nil || strings.TrimSpace(out) != mtu {
						t.Errorf("the MTU wg-cut runs with on alpha, want %s: %v\n%s", mtu, err, out)
					}
				}
			})
		}
	}
	l.pingAll([]string{"alpha", "bravo"}, l.addrs("cut"))
}

// cutsScripts makes the scripts wglink runs on a node find stand-ins for wg
// and wg-quick first. The function it returns arms one cut: the next call
// that starts with at, such as "wg syncconf", sends the script's shell the
// signal and then runs the real tool, so the shell takes the signal when
// that tool is done. What that returns says whether the cut happened.
func (l *lab) cutsScripts(name string) func(at, sig string) (wasCut func() bool) {
	l.t.Helper()
	wrapper := l.nodes[name].run[0]
	home := filepath.Dir(wrapper)
	tools := filepath.Join(home, "cut-tools")
	if err := os.Mkdir(tools, 0o755); err != nil {
		l.t.Fatal(err)
	}
	cut := filepath.Join(home, "cut")
	for _, tool := range []string{"wg", "wg-quick"} {
		real, err := exec.LookPath(tool)
		if err != nil {
			l.t.Fatal(err)
		}
		standIn := fmt.Sprintf(`#!/bin/sh
# Stands in for %[1]s in a test: at the call that %[2]s.at names, it
# signals the shell of the script that runs it. Then it is %[1]s.
if [ -e '%[2]s.at' ] && [ "%[1]s $1" = "$(cat '%[2]s.at')" ]; then
	rm -f '%[2]s.at'
	kill -s "$(cat '%[2]s.signal')" "$WGLINK_TEST_SHELL" && : >'%[2]s.done'
fi
exec '%[3]s' "$@"
`, tool, cut, real)
		if err := os.WriteFile(filepath.Join(tools, tool), []byte(standIn), 0o755); err != nil {
			l.t.Fatal(err)
		}
	}
	plain, err := os.ReadFile(wrapper)
	if err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(wrapper+".real", plain, 0o755); err != nil {
		l.t.Fatal(err)
	}
	// The shell that notes its pid becomes the command, and for a script
	// that is the shell that runs it.
	with := fmt.Sprintf(`#!/bin/sh
# Stands in for node.sh in a test: what it runs on the node finds the
# stand-ins in cut-tools first, and the pid of its first shell.
exec "$0.real" sh -c 'WGLINK_TEST_SHELL=$$ PATH=$0:$PATH; export WGLINK_TEST_SHELL PATH; exec "$@"' '%s' "$@"
`, tools)
	// A new file renamed into place: a shell may be reading the old one.
	if err := os.WriteFile(wrapper+".cut", []byte(with), 0o755); err != nil {
		l.t.Fatal(err)
	}
	if err := os.Rename(wrapper+".cut", wrapper); err != nil {
		l.t.Fatal(err)
	}
	return func(at, sig string) func() bool {
		l.t.Helper()
		os.Remove(cut + ".done")
		l.writeFile(cut+".signal", sig)
		l.writeFile(cut+".at", at)
		return func() bool {
			_, err := os.Stat(cut + ".done")
			os.Remove(cut + ".at")
			return err == nil
		}
	}
}
