package runner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestOutputLimit: a command that prints more than wglink keeps is stopped
// at once and its call fails, whichever stream it floods and however it is
// reached; one that prints just the limit is read whole.
func TestOutputLimit(t *testing.T) {
	fakeSSH(t)
	// Each flood then sleeps, so a runner that reads it all and waits for
	// the command takes a minute, and one that stops it doesn't.
	flood := func(n int, stream string) []string {
		return []string{"sh", "-c", fmt.Sprintf("head -c %d /dev/zero %s; exec sleep 60", n, stream)}
	}
	for _, tc := range []struct {
		name string
		r    Runner
		argv []string
		want string // in the error; "" for success
	}{
		{"stdout at the limit", Local{}, []string{"head", "-c", strconv.Itoa(MaxStdout), "/dev/zero"}, ""},
		{"stderr at the limit", Local{}, []string{"sh", "-c", fmt.Sprintf("head -c %d /dev/zero >&2", MaxStderr)}, ""},
		{"stdout over", Local{}, flood(MaxStdout+1, ""), "local: printed more than wglink takes from a node, so it was stopped (more than 32 MiB of output)"},
		{"stderr over", Local{}, flood(MaxStderr+1, ">&2"), "local: printed more than wglink takes from a node, so it was stopped (more than 1 MiB of messages)"},
		{"stderr over, then fails", Local{}, []string{"sh", "-c", fmt.Sprintf("head -c %d /dev/zero >&2; exit 3", MaxStderr+1)}, "(more than 1 MiB of messages)"},
		{"stdout over, through exec", Exec{Prefix: []string{"env"}}, flood(MaxStdout+1, ""), "exec env: printed more than"},
		{"stdout over, over ssh", SSH{Dest: "root@pve1"}, flood(MaxStdout+1, ""), "ssh root@pve1: printed more than"},
		{"stderr over, over ssh", SSH{Dest: "root@pve1"}, flood(MaxStderr+1, ">&2"), "ssh root@pve1: printed more than"},
		{"stdout over, through pct", PCT(Exec{Prefix: []string{"sh", "-c", `shift 4; exec "$@"`, "host"}}, 101), flood(MaxStdout+1, ""), "printed more than"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			start := time.Now()
			out, err := tc.r.Run(ctx, tc.argv, nil)
			if took := time.Since(start); took > 30*time.Second {
				t.Errorf("took %s: the command wasn't stopped", took.Round(time.Second))
			}
			if tc.want == "" {
				if err != nil {
					t.Fatalf("err = %.200v", err)
				}
				if strings.Contains(tc.name, "stdout") && len(out) != MaxStdout {
					t.Errorf("read %d bytes, want %d", len(out), MaxStdout)
				}
				return
			}
			if !errors.Is(err, ErrOutputLimit) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %.200v, want one with %q", err, tc.want)
			}
			if out != nil {
				t.Errorf("returned %d bytes of output with the error", len(out))
			}
		})
	}
}

// TestOutputLimitStopsTheCommand: the command is gone when Run returns,
// even one that would print for ever.
func TestOutputLimitStopsTheCommand(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	start := time.Now()
	_, err := Local{}.Run(ctx, []string{"sh", "-c", `echo $$ >"$0"; exec yes`, pidFile}, nil)
	if !errors.Is(err, ErrOutputLimit) {
		t.Fatalf("err = %.200v", err)
	}
	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("took %s", took.Round(time.Second))
	}
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if pid > 0 && syscall.Kill(pid, 0) == nil {
		syscall.Kill(pid, syscall.SIGKILL)
		t.Errorf("process %d still runs", pid)
	}
}

// TestWaitDelay: Run doesn't wait for something the command started that
// keeps its output open, after the command exits or its time is up.
func TestWaitDelay(t *testing.T) {
	for _, tc := range []struct {
		name    string
		script  string
		timeout time.Duration
		want    string // in the error; "" for success
	}{
		// The background sleep holds stdout and stderr.
		{"exits, a child holds the output", `sleep 60 & echo $! >"$0"; echo started`, time.Minute,
			"local: exited, but something it started kept its output open; stopped waiting after 5s"},
		{"times out, a child holds the output", `sleep 60 & echo $! >"$0"; exec sleep 60`, time.Second,
			"local: context deadline exceeded"},
		{"exits, a child holds stderr only", `sleep 60 >/dev/null & echo $! >"$0"; echo started`, time.Minute,
			"kept its output open"},
		// A daemon that lets go of the output doesn't hold anything up.
		{"exits, a child let go of the output", `sleep 60 >/dev/null 2>&1 & echo $! >"$0"; echo started`, time.Minute, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pidFile := filepath.Join(t.TempDir(), "pid")
			t.Cleanup(func() {
				if b, err := os.ReadFile(pidFile); err == nil {
					if pid, _ := strconv.Atoi(strings.TrimSpace(string(b))); pid > 0 {
						syscall.Kill(pid, syscall.SIGKILL)
					}
				}
			})
			ctx, cancel := context.WithTimeout(context.Background(), tc.timeout)
			defer cancel()
			start := time.Now()
			out, err := Local{}.Run(ctx, []string{"sh", "-c", tc.script, pidFile}, nil)
			if took := time.Since(start); took > 30*time.Second {
				t.Errorf("took %s: Run waited for the child", took.Round(time.Second))
			}
			if tc.want == "" {
				if err != nil || string(out) != "started\n" {
					t.Errorf("Run = %q, %v", out, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want one with %q", err, tc.want)
			}
		})
	}
}
