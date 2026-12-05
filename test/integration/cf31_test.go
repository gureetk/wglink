//go:build integration

package integration

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
)

// TestSSHLongHome (CF-31) runs with a real ssh and sshd, and a login that has
// no runtime directory and a home directory too long for a socket in its
// cache directory, as on a Mac whose user name is long, or a plain ssh login
// to Linux. ssh listens on its control socket under a name 17 bytes longer
// than its path, and stops with "too long for Unix domain socket" if that
// won't fit, in every command. Before, wglink chose that directory anyway
// and nothing worked; now the sockets go to a directory of the user's in /tmp.
func TestSSHLongHome(t *testing.T) {
	l := newLab(t)
	sshd := l.addSSHNode("alpha", 1)
	l.addExecNode("bravo", 2)

	home := filepath.Join(l.work, "home", strings.Repeat("h", 40))
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	// What the old code would have used, to make sure the test is not
	// vacuous: it is too long for ssh here, where sun_path is 108.
	if cache := filepath.Join(home, ".cache", "wglink-ssh"); len(cache)+1+40+1+16 < 108 {
		t.Fatalf("%s is short enough, so the test shows nothing", cache)
	}
	*l.env = append(*l.env, "HOME="+home, "XDG_RUNTIME_DIR=", "XDG_CACHE_HOME=")

	fallback := fmt.Sprintf("/tmp/wglink-ssh-%d", os.Geteuid())
	stop := func() {
		exec.Command("pkill", "-f", "^ssh: "+fallback+"/").Run()
		os.RemoveAll(fallback)
	}
	stop()
	t.Cleanup(stop)

	l.wglink("connect", "alpha", "bravo", "--name", "lab")
	l.wglink("apply", "--yes")
	if status := l.wglink("status", "--exit-code"); !strings.Contains(status, "The link is ok.") {
		t.Errorf("status:\n%s", status)
	}
	l.pingAll([]string{"alpha", "bravo"}, l.addrs("lab"))

	// The shared connection is in the directory under /tmp, which only the
	// user can enter, and nothing was made in the home directory.
	fi, err := os.Lstat(fallback)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 || fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		t.Fatalf("%s: %v, %v; want a directory of mode 0700 that the user owns", fallback, fi, err)
	}
	entries, _ := os.ReadDir(fallback)
	if len(entries) != 1 || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(entries[0].Name()) || entries[0].Type()&os.ModeSocket == 0 {
		t.Errorf("%s holds %v, want the one socket ssh made for alpha", fallback, entries)
	}
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Errorf("wglink made %v in the home directory", entries)
	}

	// The connection is shared: another command opens no new login.
	before := sshd.logins()
	l.wglink("status")
	if after := sshd.logins(); after != before {
		t.Errorf("status logged in %d more times, instead of using the shared connection", after-before)
	}

	// The number the code relies on, measured on the real ssh. A socket's path
	// is the directory, "/", the 40 characters of %C, and 17 more for ssh's
	// temporary name, and must be under sun_path: 108 here, 104 on macOS. So a
	// directory of 49 bytes works, and one of 50 is refused. The code keeps to
	// the 104 of the smaller systems, a directory of 45.
	t.Run("ssh's own limit", func(t *testing.T) {
		cfg := filepath.Join(l.work, "ssh_config")
		for _, tc := range []struct {
			n  int
			ok bool
		}{{45, true}, {49, true}, {50, false}, {60, false}} {
			t.Run(fmt.Sprint(tc.n), func(t *testing.T) {
				base, err := os.MkdirTemp("/tmp", "w")
				if err != nil {
					t.Fatal(err)
				}
				dir := filepath.Join(base, strings.Repeat("d", tc.n-len(base)-1))
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					exec.Command("pkill", "-f", "^ssh: "+dir+"/").Run()
					os.RemoveAll(base)
				})
				out, err := exec.Command("ssh", "-F", cfg, "-o", "BatchMode=yes", "-o", "ControlMaster=auto", "-o", "ControlPath="+dir+"/%C", "-o", "ControlPersist=1", "root@"+lanNet+"1", "echo", "reached").CombinedOutput()
				switch {
				case tc.ok && (err != nil || !strings.Contains(string(out), "reached")):
					t.Errorf("a directory of %d bytes: %v\n%s", tc.n, err, out)
				case !tc.ok && (err == nil || !strings.Contains(string(out), "too long for Unix domain socket")):
					t.Errorf("a directory of %d bytes: %v\n%s", tc.n, err, out)
				}
			})
		}
	})
}
