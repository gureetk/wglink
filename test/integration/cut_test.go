//go:build integration

package integration

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// Stage 3's exit criterion: an apply interrupted at any step can be run
// again to the same end state.

// cutTarget edits the inventory towards one of two targets. A: lab on
// alpha, bravo and charlie with MTU 1420, and web on alpha and bravo. B:
// lab without charlie, with MTU 1380 and keepalive 25, web removed, and a
// new network on bravo and charlie. Each apply between them creates,
// changes live, restarts and removes members and a network, and makes keys.
func (l *lab) cutTarget(b bool) {
	l.t.Helper()
	if b {
		l.wglink("net", "set", "lab", "--mtu", "1380", "--keepalive", "25")
		l.wglink("net", "leave", "lab", "charlie")
		l.wglink("net", "rm", "web")
		l.wglink("connect", "bravo", "charlie", "--name", "new")
		return
	}
	l.wglink("net", "set", "lab", "--mtu", "1420", "--keepalive", "0")
	l.wglink("net", "join", "lab", "charlie")
	l.wglink("net", "rm", "new")
	l.wglink("connect", "alpha", "bravo", "--name", "web")
}

// atTarget checks that the nodes are as cutTarget(b) describes, end to end,
// with nothing left of the scripts' files on their way.
func (l *lab) atTarget(t *testing.T, b bool) {
	t.Helper()
	ll := l.in(t)
	gone := [][2]string{{"bravo", "wg-new"}, {"charlie", "wg-new"}}
	if b {
		ll.consistent(t, "lab", []string{"alpha", "bravo"})
		ll.consistent(t, "new", []string{"bravo", "charlie"})
		gone = [][2]string{{"charlie", "wg-lab"}, {"alpha", "wg-web"}, {"bravo", "wg-web"}}
	} else {
		ll.consistent(t, "lab", []string{"alpha", "bravo", "charlie"})
		ll.consistent(t, "web", []string{"alpha", "bravo"})
	}
	for _, g := range gone {
		if _, err := ll.on(g[0], "ip", "link", "show", g[1]); err == nil {
			t.Errorf("%s still has %s", g[0], g[1])
		}
	}
	for _, n := range []string{"alpha", "bravo", "charlie"} {
		ll.noLeftovers(t, n)
	}
}

// TestKillApplyAtAnyMoment: apply is killed with SIGKILL or SIGTERM after a
// delay that sweeps over its uninterrupted length, then run once more, and
// the nodes must be as wanted. WGLINK_CUT_STEPS sets the number of delays
// for each direction (default 4; the Stage 3 sign-off ran 24 and 36).
func TestKillApplyAtAnyMoment(t *testing.T) {
	steps := 4
	if s := os.Getenv("WGLINK_CUT_STEPS"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			t.Fatalf("WGLINK_CUT_STEPS=%q", s)
		}
		steps = n
	}
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.addExecNode("charlie", 3)
	l.wglink("connect", "alpha", "bravo", "charlie", "--name", "lab", "--psk", "--mtu", "1420")
	l.wglink("connect", "alpha", "bravo", "--name", "web")
	l.wglink("apply", "--yes")

	// How long an apply in each direction takes, uninterrupted.
	var full [2]time.Duration
	for i, b := range []bool{true, false} {
		l.cutTarget(b)
		start := time.Now()
		l.wglink("apply", "--yes")
		full[i] = time.Since(start)
		l.atTarget(t, b)
	}
	cut := 0
	for i := range 2 * steps {
		b := i%2 == 0
		l.cutTarget(b)
		d := full[i%2] * time.Duration(i/2+1) / time.Duration(steps+1)
		sig := syscall.SIGKILL
		if (i/2)%2 == 1 {
			sig = syscall.SIGTERM
		}
		cmd := exec.Command(bin, "--dir", l.dir, "apply", "--yes")
		cmd.Env = append(os.Environ(), *l.env...)
		out := &lockedBuf{}
		cmd.Stdout, cmd.Stderr = out, out
		l.collectKeys()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		var err error
		select {
		case err = <-done:
		case <-time.After(d):
			cmd.Process.Signal(sig)
			err = <-done
			cut++
		}
		l.seen.WriteString(out.String())
		// A node script the kill orphaned finishes, as one whose
		// connection dropped does.
		time.Sleep(300 * time.Millisecond)
		l.collectKeys()
		t.Run(fmt.Sprintf("%02d_%s_%v_after_%v", i, map[bool]string{true: "toB", false: "toA"}[b], sig, d.Round(time.Millisecond)), func(t *testing.T) {
			ll := l.in(t)
			if out, err1 := ll.tryWglink("apply", "--yes"); err1 != nil {
				t.Errorf("run again after the cut (%v): %v\n%s", err, err1, out)
			}
			ll.atTarget(t, b)
		})
	}
	t.Logf("%d of %d applies were cut before they ended (uninterrupted: %v to B, %v to A)", cut, 2*steps, full[0].Round(time.Millisecond), full[1].Round(time.Millisecond))
}
