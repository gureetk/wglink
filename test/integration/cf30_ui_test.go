//go:build integration && ui

package integration

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gureetk/wglink/internal/state"
)

// Tests for CF-30 with the real binary and real nodes: ctrl+c in the
// dashboard during an apply, typed in a terminal. They need the dashboard,
// so they are built with the ui tag, as the wglink-ui build is (CF-33).

// termEscapes matches what a terminal reads as control rather than text:
// CSI and OSC sequences, character set and keypad switches.
var termEscapes = regexp.MustCompile(`\x1b\[[0-9;?<>=]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[()][0-9A-Za-z]|\x1b[=>78]`)

// slowNode makes every command on an exec node wait secs seconds before it
// starts, until the returned function puts the node back. A SIGTERM, as
// wglink sends a command it stops, ends the wait at once.
func (l *lab) slowNode(name string, secs int) (restore func()) {
	l.t.Helper()
	wrapper := l.nodes[name].run[0]
	orig, err := os.ReadFile(wrapper)
	if err != nil {
		l.t.Fatal(err)
	}
	fast := wrapper + ".fast"
	if err := os.WriteFile(fast, orig, 0o755); err != nil {
		l.t.Fatal(err)
	}
	slow := fmt.Sprintf("#!/bin/sh\ntrap 'kill $! 2>/dev/null; exit 143' TERM INT\nsleep %d & wait $!\ntrap - TERM INT\nexec %s \"$@\"\n", secs, fast)
	if err := os.WriteFile(wrapper, []byte(slow), 0o755); err != nil {
		l.t.Fatal(err)
	}
	return func() {
		if err := os.WriteFile(wrapper, orig, 0o755); err != nil {
			l.t.Fatal(err)
		}
	}
}

// lockFree reports whether nobody holds the flock on path.
func lockFree(t *testing.T, path string) bool {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return false
	}
	syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return true
}

// TestCtrlCInATerminal runs "wglink ui" in a terminal (script(1)), types p,
// a and y, and then ctrl+c while the apply runs: the key reaches the
// dashboard in raw mode, the apply stops and says so, the inventory's lock
// is free while the dashboard still runs, q leaves it with status 0, and
// one more apply brings the network to where it was going. The model tests
// feed the key to Update; this is the terminal around them.
//
// The apply restarts both members (a new port and MTU), and bravo waits 3
// seconds before each command, so the ctrl+c, typed a second after
// "Applying lab" shows, lands before the apply could end.
//
// The renderer writes only the cells that changed, so the test waits for
// text that is new where it shows, not, say, "Stopping lab", whose end is
// already on the screen from "Applying lab".
func TestCtrlCInATerminal(t *testing.T) {
	if out, err := exec.Command("script", "--version").CombinedOutput(); err != nil || !strings.Contains(string(out), "util-linux") {
		t.Skipf("needs util-linux's script(1): %v %s", err, out)
	}
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.wglink("connect", "alpha", "bravo", "--name", "lab", "--psk")
	l.wglink("apply", "--yes")
	l.wglink("net", "set", "lab", "--mtu", "1380", "--keepalive", "25", "--port", "51900")

	// trap '' HUP: the dashboard isn't to end when script's terminal closes
	// under it at the end, but when q is typed.
	cmd := exec.Command("script", "-qfec", fmt.Sprintf("stty cols 120 rows 40; trap '' HUP; exec %s --dir %s ui --every 1h", bin, l.dir), "/dev/null")
	cmd.Env = append(append(os.Environ(), *l.env...), "NO_COLOR=1", "TERM=xterm-256color")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out := &lockedBuf{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	var exitErr error
	go func() { exitErr = cmd.Wait(); close(exited) }()
	// screen is the text the terminal got since mark, without its escapes.
	screen := func(mark int) string {
		return strings.Join(strings.Fields(termEscapes.ReplaceAllString(out.String()[mark:], " ")), " ")
	}
	defer func() {
		select {
		case <-exited:
		default:
			cmd.Process.Kill()
			<-exited
		}
		l.seen.WriteString(out.String())
		if t.Failed() {
			t.Logf("the terminal showed:\n%s", screen(0))
		}
	}()
	// typed sends keys, and wait waits for what to show after them.
	typed := func(keys string) int {
		mark := len(out.String())
		io.WriteString(in, keys)
		return mark
	}
	wait := func(mark int, what string, d time.Duration) {
		t.Helper()
		for deadline := time.Now().Add(d); !strings.Contains(screen(mark), what); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("waited %v for %q on the screen", d, what)
			}
		}
	}
	wait(0, "q quit", time.Minute)
	wait(0, "checked ", time.Minute)
	wait(typed("p"), "a apply", 2*time.Minute)
	wait(typed("a"), "y/n", time.Minute)
	restore := l.slowNode("bravo", 3)
	applying := typed("y")
	wait(applying, "Applying lab", time.Minute)
	time.Sleep(time.Second)
	wait(typed("\x03"), "any key: back", 2*time.Minute)
	restore()
	if p := screen(applying); !strings.Contains(p, "Apply stopped by ctrl+c") || strings.Contains(p, "Apply failed") || strings.Contains(p, "Done.") {
		t.Errorf("the terminal doesn't show an apply stopped by ctrl+c")
	}
	// The dashboard still runs, and holds no lock.
	if !lockFree(t, filepath.Join(l.dir, state.LockName)) {
		t.Error("the dashboard holds the inventory's lock after the stop")
	}
	select {
	case <-exited:
		t.Fatalf("the dashboard ended after the stop: %v", exitErr)
	default:
	}
	wait(typed("x"), "q quit", time.Minute)
	typed("q")
	select {
	case <-exited:
		if exitErr != nil {
			t.Errorf("the dashboard exited with %v", exitErr)
		}
	case <-time.After(time.Minute):
		t.Fatal("q didn't leave the dashboard")
	}
	l.wglink("apply", "--yes")
	l.consistent(t, "lab", []string{"alpha", "bravo"})
	l.noLeftovers(t, "alpha")
	l.noLeftovers(t, "bravo")
}
