// Package runner runs commands on nodes: locally, over SSH, through an exec
// prefix such as docker exec, or inside a Proxmox container via its host.
//
// Commands are argv lists and never pass through a local shell. Over SSH the
// remote side does use a shell, so every argument is quoted.
package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/gureetk/wglink/internal/sanitize"
)

// What wglink keeps of a command's output. A command that prints more is
// stopped and its call fails, so a node can't make wglink hold more than
// this, however long it streams. Honest nodes print far less: the most a
// script prints is the probe on a host with a large routing table, about
// 70 bytes a route, and a status of a hub, about 300 bytes a peer, so 32
// MiB is room for some 400,000 routes or 100,000 peers. It is also twice
// the 16 MiB the QEMU guest agent itself passes back, so a VM reached
// through qm meets the agent's limit first. Scripts print errors in a line
// or two, a wg-quick trace or 15 lines of the unit's journal; 1 MiB is
// hundreds of times that.
const (
	MaxStdout = 32 << 20
	MaxStderr = 1 << 20
)

// waitDelay is how long run waits for a command's output to close once the
// command has exited or been stopped. Something it started, such as an
// ssh ProxyCommand that outlives ssh, can hold the output open; run stops
// waiting for it then.
const waitDelay = 5 * time.Second

// ErrOutputLimit reports a command that printed more than wglink keeps.
var ErrOutputLimit = errors.New("printed more than wglink takes from a node, so it was stopped")

// Runner runs commands on one node.
type Runner interface {
	// Run runs argv with stdin and returns its stdout.
	Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error)
	// String names the target in messages, e.g. "ssh root@pve1".
	String() string
}

// ExitError reports a command that ran and failed.
type ExitError struct {
	Target string
	Code   int
	// Stderr is what the command printed there, as it printed it. Error
	// shows it through sanitize.Text, since it comes from the node.
	Stderr string
}

func (e *ExitError) Error() string {
	msg := strings.TrimSpace(e.Stderr)
	if msg == "" {
		return fmt.Sprintf("%s: exit status %d", e.Target, e.Code)
	}
	return sanitize.Text(fmt.Sprintf("%s: %s", e.Target, msg))
}

// Local runs commands on this machine.
type Local struct {
	Sudo bool // use sudo -n when not root
}

func (l Local) String() string { return "local" }

// Run implements Runner.
func (l Local) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	if l.Sudo && os.Geteuid() != 0 {
		argv = append([]string{"sudo", "-n", "--"}, argv...)
	}
	return run(ctx, l.String(), argv, stdin)
}

// Exec runs commands through a fixed local prefix, e.g. docker exec -i web.
type Exec struct {
	Prefix []string
}

func (e Exec) String() string { return "exec " + strings.Join(e.Prefix, " ") }

// Run implements Runner.
func (e Exec) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	return run(ctx, e.String(), append(append([]string(nil), e.Prefix...), argv...), stdin)
}

// Via runs commands on a host with a prefix, e.g. pct exec 101 -- on a Proxmox host.
type Via struct {
	Host   Runner
	Prefix []string
	Name   string
}

func (v Via) String() string { return v.Name }

// Run implements Runner.
func (v Via) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	out, err := v.Host.Run(ctx, append(append([]string(nil), v.Prefix...), argv...), stdin)
	var ee *ExitError
	if errors.As(err, &ee) {
		return out, &ExitError{Target: v.Name, Code: ee.Code, Stderr: ee.Stderr}
	}
	return out, err
}

// PCT reaches a Proxmox container through its host.
func PCT(host Runner, vmid int) Via {
	id := fmt.Sprint(vmid)
	return Via{Host: host, Prefix: []string{"pct", "exec", id, "--"}, Name: fmt.Sprintf("pct %s on %s", id, host)}
}

// run executes argv locally and wraps failures in ExitError. It keeps at
// most MaxStdout and MaxStderr of output, stopping the command at once if
// it prints more, and doesn't wait more than waitDelay for the output to
// close, or for a command it stopped to end, after the command has exited
// or ctx has ended.
func run(ctx context.Context, target string, argv []string, stdin []byte) ([]byte, error) {
	if len(argv) == 0 {
		return nil, errors.New("empty command")
	}
	cmdCtx, stop := context.WithCancel(ctx)
	defer stop()
	cmd := exec.CommandContext(cmdCtx, argv[0], argv[1:]...)
	// Stopped, as when wglink gets SIGINT or SIGTERM, the command gets
	// SIGTERM first, so that a node script reached locally or through exec
	// cleans up what it has on its way (lib.sh's traps); ssh hangs up the
	// remote one. Whatever is still running waitDelay later is killed. Where
	// there is no SIGTERM to send (Windows), it is killed at once.
	cmd.Cancel = func() error {
		if err := cmd.Process.Signal(syscall.SIGTERM); err == nil || errors.Is(err, os.ErrProcessDone) {
			return err
		}
		return cmd.Process.Kill()
	}
	stdout := &capped{limit: MaxStdout, stop: stop}
	stderr := &capped{limit: MaxStderr, stop: stop}
	cmd.Stdin = bytes.NewReader(stdin)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.WaitDelay = waitDelay
	err := cmd.Run()
	switch {
	case stdout.over:
		return nil, fmt.Errorf("%s: %w (more than %d MiB of output)", target, ErrOutputLimit, MaxStdout>>20)
	case stderr.over:
		return nil, fmt.Errorf("%s: %w (more than %d MiB of messages)", target, ErrOutputLimit, MaxStderr>>20)
	case ctx.Err() != nil:
		return stdout.Bytes(), fmt.Errorf("%s: %w", target, ctx.Err())
	}
	var xe *exec.ExitError
	if errors.As(err, &xe) {
		return stdout.Bytes(), &ExitError{Target: target, Code: xe.ExitCode(), Stderr: stderr.String()}
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		// The command exited 0, but its output stayed open: whatever
		// still holds it could still be printing.
		return nil, fmt.Errorf("%s: exited, but something it started kept its output open; stopped waiting after %s", target, waitDelay)
	}
	if err != nil {
		return stdout.Bytes(), fmt.Errorf("%s: %w", target, err)
	}
	return stdout.Bytes(), nil
}

// capped keeps what a command prints, up to limit bytes. Past that it
// keeps nothing more, stops the command and fails the write, which also
// closes the pipe the command writes to. It has only Write, so io.Copy
// can't go around it through a ReadFrom.
type capped struct {
	buf   bytes.Buffer
	limit int
	over  bool
	stop  func()
}

func (c *capped) Write(p []byte) (int, error) {
	if c.over || c.buf.Len()+len(p) > c.limit {
		c.over = true
		c.stop()
		return 0, ErrOutputLimit
	}
	return c.buf.Write(p)
}

func (c *capped) Bytes() []byte  { return c.buf.Bytes() }
func (c *capped) String() string { return c.buf.String() }

// Quote quotes argv for a POSIX shell. Plain words stay unquoted, which also
// keeps them safe under shells like fish.
func Quote(argv []string) string {
	q := make([]string, len(argv))
	for i, a := range argv {
		q[i] = quoteWord(a)
	}
	return strings.Join(q, " ")
}

func quoteWord(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@%+=:,./-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
