//go:build integration

package integration

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestUICommandOfThisBuild: the binary under test is the build these tests
// were asked for (CF-33). The default build's "wglink ui" says where to get
// the wglink-ui build and exits 1 without reading an inventory; the
// wglink-ui build's opens the inventory and, with no terminal, says it
// needs one.
func TestUICommandOfThisBuild(t *testing.T) {
	dir := t.TempDir()
	mk := exec.Command(bin, "--dir", dir, "init")
	if out, err := mk.CombinedOutput(); err != nil {
		t.Fatalf("wglink init: %v\n%s", err, out)
	}
	cmd := exec.Command(bin, "--dir", dir, "ui")
	stdin, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	cmd.Stdin = stdin
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("wglink ui: %v, want exit status 1\n%s", err, out)
	}
	want := `wglink: this build of wglink has no dashboard: "wglink ui" is in the wglink-ui build.`
	if binTags == "ui" {
		want = `wglink: the dashboard needs a terminal; use "wglink status" in scripts`
	}
	if got := strings.TrimSpace(string(out)); !strings.HasPrefix(got, want) {
		t.Errorf("wglink ui (tags %q) printed:\n%s\nwant it to start with:\n%s", binTags, got, want)
	}
}
