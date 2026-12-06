//go:build unix

package runner

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// What ssh needs of a control socket's path (CF-31). ssh listens under a
// temporary name, ControlPath with "." and 16 characters added, and refuses
// a path of sun_path bytes or more: 108 on Linux, 104 on macOS and the BSDs.
// The tests hold MuxDir to the smaller, and write the numbers out, not
// taken from the code they test.
const (
	sunPath    = 104
	socketTail = len("/") + 40 + len(".") + 16 // "/", %C, ".", ssh's suffix
)

// fits reports whether a socket in dir has a path every system accepts.
func fits(dir string) bool { return len(dir)+socketTail < sunPath }

// shortDir makes a directory with a short path, as the tests need: t.TempDir
// is under $TMPDIR, which is long on a Mac. It stands in for /tmp, too.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "w")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// dirOfLen makes a directory, in a short one, whose path is n bytes long.
func dirOfLen(t *testing.T, n int) string {
	t.Helper()
	short := shortDir(t)
	pad := n - len(short) - 1
	if pad < 1 {
		t.Fatalf("%s is too long to make a directory of %d bytes in", short, n)
	}
	dir := filepath.Join(short, strings.Repeat("d", pad))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if len(dir) != n {
		t.Fatalf("%s is %d bytes, wanted %d", dir, len(dir), n)
	}
	return dir
}

// muxEnv sets what MuxDir looks at: the runtime directory, the home
// directory the cache directory comes from, and /tmp, which is a directory
// of the test's own.
func muxEnv(t *testing.T, xdg, home string) (tmp string) {
	t.Helper()
	t.Setenv("XDG_RUNTIME_DIR", xdg)
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("HOME", home)
	tmp = shortDir(t)
	old := muxTmp
	muxTmp = tmp
	t.Cleanup(func() { muxTmp = old })
	return tmp
}

func mustMuxDir(t *testing.T) string {
	t.Helper()
	dir, err := MuxDir()
	if err != nil {
		t.Fatalf("MuxDir: %v", err)
	}
	if !fits(dir) {
		t.Errorf("MuxDir = %s (%d bytes): ssh's socket in it would be %d bytes, and %d is too long for macOS", dir, len(dir), len(dir)+socketTail, sunPath)
	}
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Errorf("MuxDir = %s: %v, %v; want a directory of mode 0700", dir, fi, err)
	}
	return dir
}

// TestMuxDirLongHome is CF-31: with no runtime directory, as on macOS and
// over a plain ssh login, and a home directory too long for a socket in its
// cache directory, MuxDir chose that one and every ssh command then failed
// with "ControlPath too long". Now the sockets go where they fit.
func TestMuxDirLongHome(t *testing.T) {
	home := dirOfLen(t, 70)
	tmp := muxEnv(t, "", home)
	dir := mustMuxDir(t)
	if want := filepath.Join(tmp, "wglink-ssh-"+strconv.Itoa(os.Geteuid())); dir != want {
		t.Errorf("MuxDir = %s, want %s", dir, want)
	}
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Errorf("MuxDir made %d entries in the home directory it couldn't use", len(entries))
	}
	if again := mustMuxDir(t); again != dir {
		t.Errorf("a second call gave %s, the first %s", again, dir)
	}
}

// TestMuxDirNoHome: without HOME there is no cache directory.
func TestMuxDirNoHome(t *testing.T) {
	tmp := muxEnv(t, "", "")
	if dir := mustMuxDir(t); filepath.Dir(dir) != tmp {
		t.Errorf("MuxDir = %s, want one in %s", dir, tmp)
	}
}

// TestMuxDirLongRuntimeDir: a runtime directory too long for a socket is
// passed over too, for the cache directory if it fits, else for /tmp.
func TestMuxDirLongRuntimeDir(t *testing.T) {
	xdg := dirOfLen(t, 60)
	t.Run("a short cache directory", func(t *testing.T) {
		home := shortDir(t)
		muxEnv(t, xdg, home)
		dir := mustMuxDir(t)
		if !strings.HasPrefix(dir, home+string(filepath.Separator)) {
			t.Errorf("MuxDir = %s, want one in the cache directory under %s", dir, home)
		}
	})
	t.Run("a long one", func(t *testing.T) {
		tmp := muxEnv(t, xdg, dirOfLen(t, 70))
		if dir := mustMuxDir(t); filepath.Dir(dir) != tmp {
			t.Errorf("MuxDir = %s, want one in %s", dir, tmp)
		}
	})
}

// TestMuxDirShortRuntimeDir: where it fits, the runtime directory is the
// place, as before, and not the cache directory, which fits as well.
func TestMuxDirShortRuntimeDir(t *testing.T) {
	xdg := shortDir(t)
	muxEnv(t, xdg, shortDir(t))
	if dir, want := mustMuxDir(t), filepath.Join(xdg, "wglink-ssh"); dir != want {
		t.Errorf("MuxDir = %s, want %s", dir, want)
	}
}

// TestMuxDirUnusableRuntimeDir: a runtime directory that is no directory, or
// that can't be written, is passed over like one that is too long.
func TestMuxDirUnusableRuntimeDir(t *testing.T) {
	file := filepath.Join(shortDir(t), "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	home := shortDir(t)
	muxEnv(t, file, home)
	dir := mustMuxDir(t)
	if !strings.HasPrefix(dir, home+string(filepath.Separator)) {
		t.Errorf("MuxDir = %s, want one in the cache directory under %s", dir, home)
	}
}

// TestMuxDirBoundary pins the limit. The directory is wglink-ssh in the
// runtime directory; 45 bytes of path leave 58 for the socket, 103 in all, the
// most that fits under 104, and 46 don't.
func TestMuxDirBoundary(t *testing.T) {
	for _, tc := range []struct {
		n    int
		fits bool
	}{{40, true}, {44, true}, {45, true}, {46, false}, {47, false}, {60, false}} {
		t.Run(strconv.Itoa(tc.n), func(t *testing.T) {
			xdg := dirOfLen(t, tc.n-len("/wglink-ssh"))
			tmp := muxEnv(t, xdg, dirOfLen(t, 70))
			dir := mustMuxDir(t)
			own := filepath.Join(xdg, "wglink-ssh")
			if tc.fits && dir != own {
				t.Errorf("MuxDir = %s, want %s (%d bytes, which fits)", dir, own, len(own))
			}
			if !tc.fits && filepath.Dir(dir) != tmp {
				t.Errorf("MuxDir = %s for a runtime directory of %d bytes, want one in %s", dir, tc.n, tmp)
			}
		})
	}
}

// TestMuxDirFallbackIsPrivate: /tmp is shared, so the directory there must
// be this user's own, and not a link: sockets in it open the sessions.
func TestMuxDirFallbackIsPrivate(t *testing.T) {
	name := "wglink-ssh-" + strconv.Itoa(os.Geteuid())
	setup := func(t *testing.T) (tmp string) {
		return muxEnv(t, "", dirOfLen(t, 70))
	}
	refused := func(t *testing.T, why string) {
		t.Helper()
		dir, err := MuxDir()
		if err == nil {
			t.Fatalf("MuxDir = %s, want an error: %s", dir, why)
		}
		for _, want := range []string{"control sockets", "XDG_RUNTIME_DIR", name} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("the error lacks %q: %v", want, err)
			}
		}
	}

	t.Run("one left open is closed", func(t *testing.T) {
		tmp := setup(t)
		if err := os.Mkdir(filepath.Join(tmp, name), 0o755); err != nil {
			t.Fatal(err)
		}
		dir := mustMuxDir(t) // checks the mode
		if dir != filepath.Join(tmp, name) {
			t.Errorf("MuxDir = %s", dir)
		}
	})
	t.Run("a link to a directory", func(t *testing.T) {
		tmp := setup(t)
		elsewhere := shortDir(t)
		if err := os.Chmod(elsewhere, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(elsewhere, filepath.Join(tmp, name)); err != nil {
			t.Fatal(err)
		}
		refused(t, "the name is a link someone could have put there")
		if fi, _ := os.Stat(elsewhere); fi.Mode().Perm() != 0o755 {
			t.Errorf("the directory it linked to was changed to %v", fi.Mode().Perm())
		}
	})
	t.Run("a link to nothing", func(t *testing.T) {
		tmp := setup(t)
		if err := os.Symlink(filepath.Join(tmp, "nowhere"), filepath.Join(tmp, name)); err != nil {
			t.Fatal(err)
		}
		refused(t, "a dangling link")
		if _, err := os.Lstat(filepath.Join(tmp, "nowhere")); err == nil {
			t.Error("MuxDir created what the link pointed at")
		}
	})
	t.Run("a file", func(t *testing.T) {
		tmp := setup(t)
		if err := os.WriteFile(filepath.Join(tmp, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		refused(t, "a file")
	})
	t.Run("someone else's", func(t *testing.T) {
		// Be another user, with a directory that is by name theirs, owned by
		// the real one, as root would find another's.
		old := geteuid
		geteuid = func() int { return os.Geteuid() + 1 }
		t.Cleanup(func() { geteuid = old })
		tmp := setup(t)
		other := "wglink-ssh-" + strconv.Itoa(os.Geteuid()+1)
		if err := os.Mkdir(filepath.Join(tmp, other), 0o700); err != nil {
			t.Fatal(err)
		}
		dir, err := MuxDir()
		if err == nil || !strings.Contains(err.Error(), "someone else") {
			t.Fatalf("MuxDir = %s, %v; want it to refuse a directory that belongs to someone else", dir, err)
		}
	})
}

// TestPrivateDirLeavesSomeoneElsesAlone: privateDir checks who owns the
// directory before it sets the mode, so root, who may chmod anything, never
// closes another user's directory, or changes it at all, before refusing it.
// The directory is open (0755) so that a chmod would show; the user is
// faked, as in TestMuxDirFallbackIsPrivate's "someone else's", so the real one
// owns it and a chmod would go through.
func TestPrivateDirLeavesSomeoneElsesAlone(t *testing.T) {
	old := geteuid
	geteuid = func() int { return os.Geteuid() + 1 }
	t.Cleanup(func() { geteuid = old })
	dir := filepath.Join(t.TempDir(), "theirs")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := privateDir(dir); err == nil || !strings.Contains(err.Error(), "someone else") {
		t.Fatalf("privateDir(%s) = %v; want it to refuse a directory that belongs to someone else", dir, err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o755 {
		t.Errorf("privateDir refused the directory, but changed its mode from 0755 to %#o first", got)
	}
}

// TestMuxDirNothingFits: when no directory is short enough, say so, with each
// path and why it wasn't used, and what to do.
func TestMuxDirNothingFits(t *testing.T) {
	long := dirOfLen(t, 70)
	muxEnv(t, long, long)
	old := muxTmp
	muxTmp = dirOfLen(t, 80)
	t.Cleanup(func() { muxTmp = old })
	dir, err := MuxDir()
	if err == nil {
		t.Fatalf("MuxDir = %s, want an error", dir)
	}
	msg := err.Error()
	for _, want := range []string{"no directory for ssh's control sockets", "XDG_RUNTIME_DIR", "too long", long, muxTmp} {
		if !strings.Contains(msg, want) {
			t.Errorf("the error lacks %q:\n%s", want, msg)
		}
	}
	if strings.Count(msg, "too long for ssh's control sockets") < 3 {
		t.Errorf("the error doesn't give a reason for each of the three directories:\n%s", msg)
	}
}
