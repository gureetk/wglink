package runner

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestAStoppedCommandGetsSIGTERM: when wglink stops a command, as on
// SIGINT or SIGTERM to wglink, the command gets SIGTERM, so that a node
// script reached locally or through exec runs its cleanup (lib.sh's traps,
// CF-16). Before, it got SIGKILL and left its files on their way (Stage 3
// sign-off, suggestion 3). A command that ignores SIGTERM is killed
// waitDelay later.
func TestAStoppedCommandGetsSIGTERM(t *testing.T) {
	for _, tc := range []struct {
		name string
		r    Runner
	}{
		{"local", Local{}},
		{"exec", Exec{Prefix: []string{"env"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base := filepath.Join(t.TempDir(), "run")
			// The script waits for a child, so that its trap runs as soon
			// as the signal comes. The child doesn't hold the output open.
			script := `trap 'echo cleaned >"$0.cleaned"; exit 143' TERM
echo started >"$0.started"
sleep 60 >/dev/null 2>&1 &
echo $! >"$0.child"
wait`
			t.Cleanup(func() {
				if b, err := os.ReadFile(base + ".child"); err == nil {
					if pid, _ := strconv.Atoi(strings.TrimSpace(string(b))); pid > 0 {
						syscall.Kill(pid, syscall.SIGKILL)
					}
				}
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := tc.r.Run(ctx, []string{"sh", "-c", script, base}, nil)
				done <- err
			}()
			for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
				if _, err := os.Stat(base + ".started"); err == nil {
					break
				}
				if time.Since(start) > time.Minute {
					t.Fatal("the command never started")
				}
			}
			start := time.Now()
			cancel()
			var err error
			select {
			case err = <-done:
			case <-time.After(time.Minute):
				t.Fatal("Run didn't return after the stop")
			}
			if err == nil || !strings.Contains(err.Error(), "context canceled") {
				t.Errorf("err = %v", err)
			}
			if _, err := os.Stat(base + ".cleaned"); err != nil {
				t.Errorf("the command didn't clean up: %v", err)
			}
			if took := time.Since(start); took >= waitDelay {
				t.Errorf("Run took %s after the stop", took.Round(time.Millisecond))
			}
		})
	}
}

// TestACommandThatIgnoresSIGTERMIsKilled: a command that goes on after
// SIGTERM is killed waitDelay after the stop, so Run still returns.
func TestACommandThatIgnoresSIGTERMIsKilled(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	t.Cleanup(func() {
		if b, err := os.ReadFile(pidFile); err == nil {
			if pid, _ := strconv.Atoi(strings.TrimSpace(string(b))); pid > 0 {
				syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	_, err := Local{}.Run(ctx, []string{"sh", "-c", `trap '' TERM; echo $$ >"$0"; exec sleep 60`, pidFile}, nil)
	took := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "context deadline exceeded") {
		t.Errorf("err = %v", err)
	}
	if took < waitDelay || took > 30*time.Second {
		t.Errorf("Run returned after %s, want the stop and then %s", took.Round(time.Millisecond), waitDelay)
	}
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	if pid, _ := strconv.Atoi(strings.TrimSpace(string(b))); pid > 0 && syscall.Kill(pid, 0) == nil {
		t.Errorf("process %d still runs", pid)
	}
}
