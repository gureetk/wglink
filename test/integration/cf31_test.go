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

// claimMuxFallback returns /tmp/wglink-ssh-UID, the directory wglink falls
// back to for its control sockets, for this test's use alone. It is the real
// one, as wglink takes it from /tmp: where the suite runs as someone's own
// user, a wglink of theirs may keep live connections in it, and two runs of
// the suite on one machine would share it. So the test doesn't delete or end
// anything it didn't make:
//   - It makes the directory if it isn't there (mode 0755, which wglink must
//     close), and removes it at the end only then.
//   - It holds an flock on the directory while it runs, so another run of the
//     suite skips this test rather than share the directory.
//   - It skips if the directory holds anything already, as sockets there
//     are someone's connections, or if it isn't a directory of the user's,
//     which wglink would refuse.
//   - At the end it asks the master on each socket that appeared while it
//     ran to exit (ssh -O exit), and removes that socket.
//
// On a CI runner the directory isn't there, so the test runs; a skip there
// fails the run, as every skip CI doesn't expect does.
func claimMuxFallback(t *testing.T) string {
	t.Helper()
	dir := fmt.Sprintf("/tmp/wglink-ssh-%d", os.Geteuid())
	created := false
	switch err := os.Mkdir(dir, 0o700); {
	case err == nil:
		created = true
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	case !os.IsExist(err):
		t.Fatal(err)
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		t.Skipf("%s is there and isn't a directory of this user's (%v, %v), which wglink would refuse; run the suite where it isn't", dir, fi, err)
	}
	f, err := os.Open(dir)
	if err != nil {
		t.Skipf("%s: %v", dir, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		t.Skipf("another run of this suite is using %s (%v); this test would share it", dir, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) > 0 {
		f.Close()
		t.Skipf("%s holds %d entries this test didn't make (%v): a wglink of this user's may be using them, and the test would mix its connection with theirs", dir, len(entries), err)
	}
	t.Cleanup(func() {
		defer f.Close()
		// The directory was empty when the test began, so whatever is in it
		// now is the test's.
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			sock := filepath.Join(dir, e.Name())
			if e.Type()&os.ModeSocket != 0 {
				exec.Command("ssh", "-F", "/dev/null", "-o", "ControlPath="+sock, "-O", "exit", "wglink-test").Run()
			}
			os.Remove(sock)
		}
		if created {
			if err := os.Remove(dir); err != nil {
				t.Errorf("removing the directory the test made: %v", err)
			}
		}
	})
	return dir
}

// TestSSHLongHome (CF-31) runs with a real ssh and sshd, and a login that has
// no runtime directory and a home directory too long for a socket in its
// cache directory, as on a Mac whose user name is long, or a plain ssh login
// to Linux. ssh listens on its control socket under a name 17 bytes longer
// than its path, and stops with "too long for Unix domain socket" if that
// won't fit, in every command. Before, wglink chose that directory anyway
// and nothing worked; now the sockets go to a directory of the user's in /tmp.
func TestSSHLongHome(t *testing.T) {
	// First, so that a skip comes before the lab is built.
	fallback := claimMuxFallback(t)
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

	l.wglink("connect", "alpha", "bravo", "--name", "lab")
	l.wglink("apply", "--yes")
	if status := l.wglink("status", "--exit-code"); !strings.Contains(status, "The link is ok.") {
		t.Errorf("status:\n%s", status)
	}
	l.pingAll([]string{"alpha", "bravo"}, l.addrs("lab"))

	// The shared connection is in the directory under /tmp, which only the
	// user can enter (claimMuxFallback left it open), and nothing was made
	// in the home directory.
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
