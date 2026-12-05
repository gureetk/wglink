package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CF-26: a wglink.yaml in the working directory outranks the user's own in
// ~/.config/wglink, and its exec: prefixes run even for plan, status and
// ui. A command that takes it says which file, once, on stderr.

// cf26Dirs makes a working directory and a user config directory that each
// hold an inventory with no nodes, and goes to the working directory.
func cf26Dirs(t *testing.T) (work, cfg string) {
	t.Helper()
	root := t.TempDir()
	work = filepath.Join(root, "work")
	cfg = filepath.Join(root, "cfg", "wglink")
	for _, d := range []string{work, cfg} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "wglink.yaml"), []byte("version: 1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("WGLINK_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "cfg"))
	t.Chdir(work)
	return work, cfg
}

// cf26Commands are commands that open the inventory, by each way they do.
var cf26Commands = [][]string{
	{"node", "list"},              // open
	{"plan"},                      // session
	{"apply", "--yes"},            // session
	{"status", "--json"},          // status
	{"state", "rebuild", "--yes"}, // state
	{"net", "create", "labx"},     // edit
	{"ui"},                        // open, then the terminal check
}

func TestWorkingDirectoryInventoryIsNamed(t *testing.T) {
	work, cfg := cf26Dirs(t)
	// The path is the one the file has, absolute, even though Find says ".".
	abs, err := filepath.EvalSymlinks(filepath.Join(work, "wglink.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range cf26Commands {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var out bytes.Buffer
			stderr, _ := runCLITo(&out, args...)
			if n := strings.Count(stderr, "wglink: using "); n != 1 {
				t.Fatalf("stderr has the notice %d times, want once:\n%s", n, stderr)
			}
			got := stderr[strings.Index(stderr, "wglink: using "):]
			if line, _, _ := strings.Cut(got, "\n"); !strings.Contains(line, abs) || !strings.Contains(line, "current directory") || !strings.Contains(line, "exec:") {
				t.Errorf("notice = %q, want the path %s, the current directory and exec:", line, abs)
			}
			if strings.Contains(out.String(), "wglink: using") {
				t.Errorf("stdout has the notice:\n%s", out.String())
			}
		})
	}

	t.Run("stdout is the same as with --dir", func(t *testing.T) {
		var a, b bytes.Buffer
		if _, err := runCLITo(&a, "status", "--json"); err != nil {
			t.Fatal(err)
		}
		stderr, err := runCLITo(&b, "--dir", work, "status", "--json")
		if err != nil || stderr != "" {
			t.Fatalf("with --dir: %v, stderr %q", err, stderr)
		}
		if a.String() != b.String() {
			t.Errorf("stdout differs:\n%s\nwith --dir:\n%s", a.String(), b.String())
		}
		var v any
		if err := json.Unmarshal(a.Bytes(), &v); err != nil {
			t.Errorf("stdout isn't JSON: %v\n%s", err, a.String())
		}
	})

	quiet := func(name string, setup func(t *testing.T), args ...string) {
		t.Run(name, func(t *testing.T) {
			setup(t)
			var out bytes.Buffer
			if stderr, _ := runCLITo(&out, args...); strings.Contains(stderr, "wglink: using") {
				t.Errorf("stderr:\n%s", stderr)
			}
		})
	}
	// An inventory the user named, or their own, is no surprise.
	quiet("--dir", func(*testing.T) {}, "--dir", work, "node", "list")
	quiet("--dir to the other one", func(*testing.T) {}, "--dir", cfg, "node", "list")
	quiet("WGLINK_DIR", func(t *testing.T) { t.Setenv("WGLINK_DIR", work) }, "node", "list")
	quiet("the user's own", func(t *testing.T) {
		if err := os.Remove(filepath.Join(work, "wglink.yaml")); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.WriteFile(filepath.Join(work, "wglink.yaml"), []byte("version: 1\n"), 0o644) })
	}, "node", "list")
	quiet("working in the user's own directory", func(t *testing.T) { t.Chdir(cfg) }, "node", "list")
	quiet("init", func(t *testing.T) { t.Chdir(t.TempDir()) }, "init")
	quiet("no inventory", func(t *testing.T) {
		t.Chdir(t.TempDir())
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	}, "node", "list")
}

// TestInventoryNoticeIsInert: the path is a directory name someone chose,
// and it goes to a terminal.
func TestInventoryNoticeIsInert(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "proj\x1b]0;owned\x07\u202e")
	if err := os.Mkdir(work, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "wglink.yaml"), []byte("version: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WGLINK_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "cfg"))
	t.Chdir(work)
	var out bytes.Buffer
	stderr, err := runCLITo(&out, "node", "list")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr, "wglink: using ") || strings.ContainsAny(stderr[:len(stderr)-1], "\x1b\x07\u202e\n") {
		t.Errorf("stderr = %q", stderr)
	}
}

// TestNodeAddRefusesOddSSH: the commands that take a destination refuse
// what the inventory would refuse, before anything is saved.
func TestNodeAddRefusesOddSSH(t *testing.T) {
	dir := t.TempDir()
	wg(t, dir, "init")
	before, err := os.ReadFile(filepath.Join(dir, "wglink.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, dest := range []string{"root@host;touch /tmp/x", "$(id)@host", "a b", "root@host:22", "ssh://root@host/x", "root@`id`"} {
		wgErr(t, dir, "ssh: ", "node", "add", "x", "--ssh", dest, "--no-check")
	}
	after, err := os.ReadFile(filepath.Join(dir, "wglink.yaml"))
	if err != nil || !bytes.Equal(before, after) {
		t.Errorf("wglink.yaml changed (%v):\n%s", err, after)
	}
	for i, dest := range []string{"root@192.168.1.10", "pi-garage", "ssh://admin@nas.lan:2222", "root@fd00::1"} {
		wg(t, dir, "node", "add", fmt.Sprintf("n%d", i), "--ssh", dest, "--no-check")
	}
}
