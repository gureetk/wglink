package cli

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// The Stage 4 sign-off's optional suggestion 1: export -o writes a temp
// file and renames it over the path, so a symlink, a FIFO or a device there
// was replaced by a file holding the private key (as root, "-o /dev/stdout"
// replaced /dev/stdout). An -o path that exists must be a regular file; it
// is checked before a key pair is made.

func TestExportOutputMustBeARegularFile(t *testing.T) {
	for _, tc := range []struct {
		name string
		make func(t *testing.T, dir string) string // makes the -o path
		want string
	}{
		{"a symlink to a file", func(t *testing.T, dir string) string {
			target := filepath.Join(dir, "target.conf")
			if err := os.WriteFile(target, []byte("old\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return symlink(t, target, filepath.Join(dir, "phone.conf"))
		}, "is a symlink"},
		{"a symlink to a directory", func(t *testing.T, dir string) string {
			return symlink(t, t.TempDir(), filepath.Join(dir, "phone.conf"))
		}, "is a symlink"},
		{"a symlink to nothing", func(t *testing.T, dir string) string {
			return symlink(t, filepath.Join(dir, "nothing"), filepath.Join(dir, "phone.conf"))
		}, "is a symlink"},
		{"a symlink like /dev/stdout", func(t *testing.T, dir string) string {
			return symlink(t, "/proc/self/fd/1", filepath.Join(dir, "stdout"))
		}, "is a symlink"},
		{"a FIFO", func(t *testing.T, dir string) string {
			path := filepath.Join(dir, "phone.fifo")
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Skipf("mkfifo: %v", err)
			}
			return path
		}, "is a FIFO"},
		{"a device", func(t *testing.T, dir string) string {
			// Only root can make one; a copy of /dev/null (1, 3), so that
			// nothing real is at stake if the check ever goes.
			if runtime.GOOS != "linux" || os.Geteuid() != 0 {
				t.Skip("needs root on Linux to make a device")
			}
			path := filepath.Join(dir, "null")
			if err := syscall.Mknod(path, syscall.S_IFCHR|0o600, 1<<8|3); err != nil {
				t.Skipf("mknod: %v", err)
			}
			return path
		}, "is a device"},
		{"a directory", func(t *testing.T, dir string) string {
			path := filepath.Join(dir, "phone.d")
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			return path
		}, "is a directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, fakes := cf17Lab(t)
			out := t.TempDir()
			path := tc.make(t, out)
			was := snapshot(t, out)
			before := filesOf(t, dir, fakes)
			_, err := runCLITo(io.Discard, "--dir", dir, "export", "lab", "phone", "-o", path)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "-o "+path) {
				t.Errorf("err = %v, want one naming -o %s that %s", err, path, tc.want)
			}
			// No key pair made, nothing stored or recorded, and the
			// directory is as it was: the path is what it was, a target
			// is unchanged, and no temp file is left.
			sameFiles(t, before, filesOf(t, dir, fakes))
			if now := snapshot(t, out); now != was {
				t.Errorf("the directory changed:\n%s\n->\n%s", was, now)
			}
		})
	}
}

// TestExportOutputToARegularFileOrStdout: a regular file at the path is
// replaced as before, and "-o -" writes to stdout instead of a file named
// "-".
func TestExportOutputToARegularFileOrStdout(t *testing.T) {
	t.Run("a regular file", func(t *testing.T) {
		dir, _ := cf17Lab(t)
		path := filepath.Join(t.TempDir(), "phone.conf")
		if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := runCLITo(io.Discard, "--dir", dir, "export", "lab", "phone", "-o", path); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Lstat(path)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v, %v", path, fi.Mode(), err)
		}
		if b, _ := os.ReadFile(path); !bytes.Contains(b, []byte("[Interface]")) {
			t.Error("the file has no config")
		}
	})
	t.Run("-o -", func(t *testing.T) {
		dir, _ := cf17Lab(t)
		t.Chdir(t.TempDir())
		var out bytes.Buffer
		if _, err := runCLITo(&out, "--dir", dir, "export", "lab", "phone", "-o", "-"); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "[Interface]") {
			t.Error("nothing on stdout")
		}
		if _, err := os.Lstat("-"); err == nil {
			t.Error(`wrote a file named "-"`)
		}
	})
}

func symlink(t *testing.T, target, path string) string {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	return path
}

// snapshot lists dir's entries with their types, a symlink's target, and a
// hash of each regular file, which may hold a private key.
func snapshot(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString(e.Name() + " " + fi.Mode().Type().String())
		if fi.Mode()&fs.ModeSymlink != 0 {
			to, _ := os.Readlink(path)
			b.WriteString(" -> " + to)
		}
		if fi.Mode().IsRegular() {
			c, _ := os.ReadFile(path)
			fmt.Fprintf(&b, " sha256:%x", sha256.Sum256(c))
		}
		b.WriteString("\n")
	}
	return b.String()
}
