package cli

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// RA6-02 (re-audit after Stage 6): export -o writes the config, with the
// device's private key and its preshared keys, to a temp file beside the
// output, and then moves it into place. SIGINT and SIGTERM unwind and
// delete the file; a kill -9, an OOM kill or a power cut between the write
// and the move leaves it. README has users export into the inventory's
// directory and keeps exports out of git with the .gitignore that init
// writes, whose "*.conf" didn't match the temp file's name,
// ".wglink-export-NNN", so "git add -A" took it.

// gitIgnores runs git in dir, a new repository, with no ignore rules but
// dir's own, and reports whether git ignores a path. It skips the test
// where there is no git.
func gitIgnores(t *testing.T, dir string) (ignored func(name string) bool, status func() string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	home := t.TempDir() // no user-level ignore file of the machine's
	git := func(args ...string) ([]byte, error) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME="+home, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		return cmd.Output()
	}
	if _, err := git("init", "-q"); err != nil {
		t.Skipf("git init: %v", err)
	}
	ignored = func(name string) bool {
		// git check-ignore exits 0 for an ignored path and 1 for one that
		// isn't; anything else is git failing.
		_, err := git("check-ignore", "-q", "--no-index", name)
		var ee *exec.ExitError
		if err != nil && !(errors.As(err, &ee) && ee.ExitCode() == 1) {
			t.Fatalf("git check-ignore %s: %v", name, err)
		}
		return err == nil
	}
	status = func() string {
		out, err := git("status", "--porcelain", "--untracked-files=all")
		if err != nil {
			t.Fatalf("git status: %v", err)
		}
		return string(out)
	}
	return ignored, status
}

// TestInitIgnoresExportsTempFile: the file export -o writes first, named as
// the export names it, is one the .gitignore that init writes keeps out of
// git, beside the inventory and in a directory under it.
func TestInitIgnoresExportsTempFile(t *testing.T) {
	dir := t.TempDir()
	wg(t, dir, "init")
	var temps []string
	for _, out := range []string{"phone.conf", filepath.Join("exports", "laptop.conf")} {
		path := filepath.Join(dir, out)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := exportFile(path)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		rel, _ := filepath.Rel(dir, f.Name())
		temps = append(temps, rel)

		// What the .gitignore says, read as git reads a pattern without a
		// slash: against the file's name, in any directory. This much
		// holds without git too.
		ignore, err := os.ReadFile(filepath.Join(dir, ".gitignore"))
		if err != nil {
			t.Fatal(err)
		}
		covered := false
		for line := range strings.Lines(string(ignore)) {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.Contains(line, "/") {
				continue
			}
			if ok, _ := filepath.Match(line, filepath.Base(f.Name())); ok {
				covered = true
			}
		}
		if !covered {
			t.Errorf("no line of init's .gitignore takes %s:\n%s", rel, ignore)
		}
	}

	ignored, status := gitIgnores(t, dir)
	for _, rel := range temps {
		if !ignored(rel) {
			t.Errorf("git doesn't ignore %s, export's temp file", rel)
		}
	}
	if st := status(); strings.Contains(st, ".wglink-export-") {
		t.Errorf("git status lists export's temp file:\n%s", st)
	}
}

// TestAKilledExportLeavesNothingForGit is the re-audit's own test: it kills
// export -o with SIGKILL between the write of its temp file and the move,
// and checks that what is left is the owner's alone and ignored by git.
// strace holds the export's fsync, the step between the two. The export
// runs in this test's binary, started again under strace.
func TestAKilledExportLeavesNothingForGit(t *testing.T) {
	if os.Getenv("WGLINK_TEST_EXPORT_CHILD") == "1" {
		runCLI("--dir", os.Getenv("WGLINK_TEST_EXPORT_DIR"), "export", "lab", "phone", "-o", os.Getenv("WGLINK_TEST_EXPORT_OUT"))
		return
	}
	strace, err := exec.LookPath("strace")
	if err != nil {
		t.Skip("no strace")
	}
	// strace needs ptrace, which a container or a seccomp policy can
	// refuse, and an strace new enough to delay a call (4.22).
	hold := []string{"-f", "-qq", "-o", "/dev/null", "-e", "trace=fsync", "-e", "inject=fsync:delay_enter=20000000"}
	if out, err := exec.Command(strace, append(hold, "true")...).CombinedOutput(); err != nil {
		t.Skipf("strace can't trace here: %v: %s", err, bytes.TrimSpace(out))
	}

	dir, _ := cf17Lab(t)
	out := filepath.Join(dir, "phone.conf")
	cmd := exec.Command(strace, append(hold, os.Args[0], "-test.run=^TestAKilledExportLeavesNothingForGit$")...)
	cmd.Env = append(os.Environ(), "WGLINK_TEST_EXPORT_CHILD=1", "WGLINK_TEST_EXPORT_DIR="+dir, "WGLINK_TEST_EXPORT_OUT="+out)
	// A group of its own, so that the kill takes strace and the export.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	killed := false
	kill := func() {
		if !killed {
			syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			cmd.Wait()
			killed = true
		}
	}
	t.Cleanup(kill)

	// The temp file once the config is in it: the export then waits in
	// fsync, before the move.
	var tmp string
	for deadline := time.Now().Add(2 * time.Minute); tmp == "" && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		matches, _ := filepath.Glob(filepath.Join(dir, exportTemp))
		for _, m := range matches {
			if b, _ := os.ReadFile(m); bytes.Contains(b, []byte("PrivateKey = ")) {
				tmp = m
			}
		}
	}
	kill()
	if tmp == "" {
		t.Fatal("the export's temp file never held the config")
	}
	fi, err := os.Stat(tmp)
	if err != nil {
		t.Fatalf("the killed export's temp file is gone: %v", err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatalf("the export got to the move before the kill; %s is there", out)
	}
	if m := fi.Mode().Perm(); m != 0o600 {
		t.Errorf("the temp file has mode %v, want 0600", m)
	}

	ignored, status := gitIgnores(t, dir)
	if name := filepath.Base(tmp); !ignored(name) {
		t.Errorf("git doesn't ignore %s, which holds the device's private key", name)
	}
	if st := status(); strings.Contains(st, ".wglink-export-") {
		t.Errorf("git status lists the killed export's temp file:\n%s", st)
	}
}
