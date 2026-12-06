package atomicfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteKeepsModeAndCleansUp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", fi.Mode().Perm())
	}
	if b, _ := os.ReadFile(path); string(b) != "new" {
		t.Errorf("content = %q", b)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("temp files left behind: %v", entries)
	}
}

func TestWriteNewFileUsesPerm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := Write(path, []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, want 0640", fi.Mode().Perm())
	}
}

func TestWriteMissingDir(t *testing.T) {
	if err := Write(filepath.Join(t.TempDir(), "no", "f"), nil, 0o644); err == nil {
		t.Error("Write into a missing directory succeeded")
	}
}

// Write keeps the mode of a file that is there, but never one that has a
// permission perm doesn't: a file somebody made group-writable, or
// executable, comes out as wide as perm asked for at most.
func TestWriteNeverWidensTheMode(t *testing.T) {
	for _, c := range []struct {
		name        string
		have, asked os.FileMode
		want        os.FileMode
	}{
		{"narrower stays", 0o600, 0o644, 0o600},
		{"same", 0o644, 0o644, 0o644},
		{"group-writable", 0o664, 0o644, 0o644},
		{"world-writable", 0o666, 0o644, 0o644},
		{"executable", 0o755, 0o644, 0o644},
		{"wider than a private ask", 0o644, 0o600, 0o600},
		{"world-readable, private ask", 0o604, 0o600, 0o600},
		{"group read stays", 0o640, 0o644, 0o640},
		{"only what both have", 0o660, 0o644, 0o640},
		{"nothing asked", 0o644, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "f")
			if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, c.have); err != nil { // not the umask's
				t.Fatal(err)
			}
			if err := Write(path, []byte("new"), c.asked); err != nil {
				t.Fatal(err)
			}
			fi, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != c.want {
				t.Errorf("a file at %04o written with %04o is %04o, want %04o", c.have, c.asked, fi.Mode().Perm(), c.want)
			}
		})
	}
}

// TestFinishMovesATempFileIntoPlace: Finish takes a temp file its caller
// made and filled, as export does with the one that holds a private key.
// The file keeps the mode os.CreateTemp gave it, and replaces what was at
// path, which Write's rule about an existing file's mode doesn't touch.
func TestFinishMovesATempFileIntoPlace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.conf")
	if err := os.WriteFile(path, []byte("old"), 0o400); err != nil {
		t.Fatal(err)
	}
	tmp, err := os.CreateTemp(dir, ".out-*")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.Write([]byte("new")); err != nil {
		t.Fatal(err)
	}
	if err := Finish(tmp, path); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "new" {
		t.Errorf("content = %q", b)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want the temp file's 0600", fi.Mode().Perm())
	}
	if _, err := os.Stat(tmp.Name()); err == nil {
		t.Error("the temp file is still there")
	}
}
