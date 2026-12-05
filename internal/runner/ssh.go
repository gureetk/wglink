package runner

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SSH runs commands over OpenSSH, so ~/.ssh/config, agents, jump hosts and
// known_hosts all work as usual. It never prompts and never skips host key checks.
type SSH struct {
	Dest   string // user@host, ssh://user@host:port or a ~/.ssh/config alias
	Sudo   bool   // run as root through sudo -n
	Config string // passed as ssh -F when set
	MuxDir string // directory for shared connections; empty opens one per command
}

func (s SSH) String() string { return "ssh " + s.Dest }

// Run implements Runner.
func (s SSH) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	if s.Sudo {
		argv = append([]string{"sudo", "-n", "--"}, argv...)
	}
	cmd := append(append([]string{"ssh"}, s.args()...), "--", s.Dest, Quote(argv))
	out, err := run(ctx, s.String(), cmd, stdin)
	var ee *ExitError
	if errors.As(err, &ee) {
		ee.Stderr = withHint(ee.Stderr)
	}
	return out, err
}

// Fresh returns a copy that opens a new connection rather than reusing one,
// to prove a host is still reachable after a network change.
func (s SSH) Fresh() SSH {
	s.MuxDir = ""
	return s
}

// Host returns the hostname ssh would connect to, after ~/.ssh/config.
func (s SSH) Host(ctx context.Context) (string, error) {
	args := []string{"ssh", "-G"}
	if s.Config != "" {
		args = append(args, "-F", s.Config)
	}
	out, err := run(ctx, s.String(), append(args, "--", s.Dest), nil)
	if err != nil {
		return "", err
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if host, ok := strings.CutPrefix(sc.Text(), "hostname "); ok {
			return host, nil
		}
	}
	return "", fmt.Errorf("%s: ssh -G printed no hostname", s)
}

func (s SSH) args() []string {
	a := []string{"-T",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=10",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=3",
	}
	if s.Config != "" {
		a = append(a, "-F", s.Config)
	}
	if s.MuxDir == "" {
		return append(a, "-o", "ControlMaster=no", "-o", "ControlPath=none")
	}
	return append(a,
		"-o", "ControlMaster=auto",
		"-o", "ControlPath="+filepath.Join(s.MuxDir, "%C"),
		"-o", "ControlPersist=60",
	)
}

// A Unix socket's path has to be shorter than sizeof(sun_path): 108 bytes on
// Linux, 104 on macOS and the BSDs, counting the final NUL. ssh listens on its
// control socket under a temporary name, the ControlPath with "." and 16
// random characters added. If the path, or that, is too long, ssh stops with
// "ControlPath too long" or `unix_listener: path "..." too long for Unix domain
// socket` and exit status 255, in every command, since each is ready to be the
// master. %C, which names the socket, is 40 characters. The 104 of the smaller
// systems serves for all, so one rule decides where the sockets go.
const (
	sunPathSize  = 104
	muxSocketLen = 1 + 40 + 1 + 16 // "/", %C, ".", ssh's suffix
)

// muxTmp is the directory MuxDir falls back to when no other directory is
// short enough; a variable so that tests needn't use the real one.
var muxTmp = "/tmp"

// geteuid is os.Geteuid, a variable so that tests can be someone else.
var geteuid = os.Geteuid

// MuxDir returns a private directory for SSH control sockets: in
// $XDG_RUNTIME_DIR if that is set, else in the user's cache directory, and if
// neither is there, or its path is too long for a socket, in a directory of
// this user's in /tmp, as tmux does. The connections stay open for 60
// seconds after wglink ends, so that the next command starts at once.
func MuxDir() (string, error) {
	var tried []error
	try := func(dir string) bool {
		if n := len(dir) + muxSocketLen; n >= sunPathSize {
			tried = append(tried, fmt.Errorf("%s: too long for ssh's control sockets (its socket path would take %d bytes, and %d is the most)", dir, n, sunPathSize-1))
			return false
		}
		if err := privateDir(dir); err != nil {
			tried = append(tried, err)
			return false
		}
		return true
	}
	if base := os.Getenv("XDG_RUNTIME_DIR"); base != "" {
		if dir := filepath.Join(base, "wglink-ssh"); try(dir) {
			return dir, nil
		}
	}
	if base, err := os.UserCacheDir(); err != nil {
		tried = append(tried, err)
	} else if dir := filepath.Join(base, "wglink-ssh"); try(dir) {
		return dir, nil
	}
	if dir := filepath.Join(muxTmp, fmt.Sprintf("wglink-ssh-%d", geteuid())); try(dir) {
		return dir, nil
	}
	return "", fmt.Errorf("no directory for ssh's control sockets (set XDG_RUNTIME_DIR to a short directory of yours):\n  %w", errors.Join(tried...))
}

// privateDir makes dir, a directory of the current user's that nobody else
// can enter. Sockets in it grant access to open sessions, so a directory that
// is a link, or that someone else owns, as one made in /tmp ahead of time
// could be, is refused.
func privateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s isn't a directory (it is a %s)", dir, fi.Mode().Type())
	}
	if !ownedByUs(fi) {
		return fmt.Errorf("%s belongs to someone else", dir)
	}
	return os.Chmod(dir, 0o700)
}

// withHint adds advice for the failures people hit most.
func withHint(stderr string) string {
	hints := []struct{ match, hint string }{
		{"Permission denied (publickey", "set up key-based login (e.g. ssh-copy-id); wglink can't type passwords"},
		{"Host key verification failed", "connect once with plain ssh to check and accept the host key"},
		{"a password is required", "allow this user passwordless sudo, or connect as root"},
		{"a terminal is required", "allow this user passwordless sudo, or connect as root"},
		{"Could not resolve hostname", "check the address, or add a Host entry to ~/.ssh/config"},
	}
	for _, h := range hints {
		if strings.Contains(stderr, h.match) {
			return strings.TrimSpace(stderr) + "\nhint: " + h.hint
		}
	}
	return stderr
}
