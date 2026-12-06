//go:build !ui

package cli

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

// CF-33 (decision D5): the default build leaves the dashboard out, and its
// "wglink ui" says where to get the wglink-ui build, which has it.

// TestUIInTheDefaultBuild: "wglink ui", its alias and its flags fail with
// where to get the wglink-ui build, for this release, without looking for
// an inventory; --help shows the same and succeeds.
func TestUIInTheDefaultBuild(t *testing.T) {
	t.Setenv("WGLINK_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Chdir(t.TempDir()) // no wglink.yaml anywhere
	wants := []string{
		`this build of wglink has no dashboard: "wglink ui" is in the wglink-ui build.`,
		"https://github.com/gureetk/wglink/releases/tag/v1.2.3\n",
		"go install -tags ui github.com/gureetk/wglink/cmd/wglink@v1.2.3\n",
	}
	for _, args := range [][]string{
		{"ui"},
		{"tui"},
		{"ui", "--every", "100ms"},
		{"ui", "extra", "args"},
		{"--dir", "/nonexistent", "ui"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var out bytes.Buffer
			stderr, err := runCLITo(&out, args...)
			if err == nil {
				t.Fatal("succeeded, want an error")
			}
			for _, want := range wants {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error lacks %q:\n%v", want, err)
				}
			}
			if out.Len() > 0 || stderr != "" {
				t.Errorf("printed more than the error: stdout %q, stderr %q", out.String(), stderr)
			}
		})
	}

	t.Run("help", func(t *testing.T) {
		for _, args := range [][]string{{"ui", "--help"}, {"ui", "-h"}, {"help", "ui"}} {
			out, err := runCLI(args...)
			if err != nil {
				t.Errorf("%s: %v", strings.Join(args, " "), err)
			}
			for _, want := range wants[1:] {
				if !strings.Contains(out, want) {
					t.Errorf("%s lacks %q:\n%s", strings.Join(args, " "), want, out)
				}
			}
		}
	})

	t.Run("listed", func(t *testing.T) {
		out, err := runCLI("--help")
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(`(?m)^  ui +Watch your networks from a dashboard \(in the wglink-ui build\)$`).MatchString(out) {
			t.Errorf("wglink --help doesn't list ui with where it is:\n%s", out)
		}
	})
}

// TestUIElsewhere: a release points to its own release and version; any
// other build to the latest.
func TestUIElsewhere(t *testing.T) {
	for _, c := range []struct{ version, release, at string }{
		{"v1.2.3", "releases/tag/v1.2.3", "v1.2.3"},
		{"v10.0.17", "releases/tag/v10.0.17", "v10.0.17"},
		{"(devel)", "releases/latest", "latest"},
		{"", "releases/latest", "latest"},
		{"v1.2.4-0.20261206120000-0123456789ab", "releases/latest", "latest"},
		{"v1.2.3+dirty", "releases/latest", "latest"},
		{"v1.2.3\nv9.9.9", "releases/latest", "latest"},
	} {
		got := uiElsewhere(c.version)
		for _, want := range []string{
			"\n  https://github.com/gureetk/wglink/" + c.release + "\n",
			"\n  go install -tags ui github.com/gureetk/wglink/cmd/wglink@" + c.at + "\n",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("uiElsewhere(%q) lacks %q:\n%s", c.version, want, got)
			}
		}
	}
}
