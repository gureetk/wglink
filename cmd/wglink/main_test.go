package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// CF-33, decision D5: the default build, which "go install" and the
// wglink release binary are, holds wglink's own code, Go's, and these
// modules only. The dashboard and the modules only it needs are in the
// wglink-ui build, made with the ui build tag. A module added to the
// default build has to be added here, with the reason.
var defaultModules = map[string]string{
	"github.com/spf13/cobra":               "commands, flags, help and shell completions",
	"github.com/spf13/pflag":               "cobra's flags",
	"go.yaml.in/yaml/v4":                   "wglink.yaml, read and edited with its comments kept",
	"github.com/inconshreveable/mousetrap": "cobra's, on Windows only",
}

// dashboardModules are modules the dashboard needs; the wglink-ui build
// must have them, or the tag no longer puts the dashboard in.
var dashboardModules = []string{"charm.land/bubbletea/v2", "charm.land/bubbles/v2", "charm.land/lipgloss/v2"}

// goCmd runs the go command for a build with the given tags, whatever
// tags this test was built with or GOFLAGS asks for.
func goCmd(t *testing.T, env []string, args ...string) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("no go command: %v", err)
	}
	cmd := exec.Command("go", args...)
	cmd.Env = append(append(os.Environ(), "GOFLAGS=", "CGO_ENABLED=0"), env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return string(out)
}

// listDeps returns the modules and wglink packages a build of wglink for
// goos links.
func listDeps(t *testing.T, goos, tags string) (modules, packages []string) {
	t.Helper()
	out := goCmd(t, []string{"GOOS=" + goos}, "list", "-deps", "-tags="+tags,
		"-f", "{{with .Module}}{{if .Main}}package {{$.ImportPath}}{{else}}module {{.Path}}{{end}}{{end}}",
		"github.com/gureetk/wglink/cmd/wglink")
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		kind, name, _ := strings.Cut(line, " ")
		switch {
		case kind == "module" && !slices.Contains(modules, name):
			modules = append(modules, name)
		case kind == "package":
			packages = append(packages, name)
		}
	}
	return modules, packages
}

func TestDefaultBuildHasNoDashboard(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows", "freebsd"} {
		t.Run(goos, func(t *testing.T) {
			modules, packages := listDeps(t, goos, "")
			for _, m := range modules {
				if _, ok := defaultModules[m]; !ok {
					t.Errorf("the default build links %s, which isn't one of its modules", m)
				}
			}
			if slices.Contains(packages, "github.com/gureetk/wglink/internal/tui") {
				t.Error("the default build links the dashboard, internal/tui")
			}

			modules, packages = listDeps(t, goos, "ui")
			for _, m := range dashboardModules {
				if !slices.Contains(modules, m) {
					t.Errorf("the wglink-ui build (-tags ui) doesn't link %s", m)
				}
			}
			if !slices.Contains(packages, "github.com/gureetk/wglink/internal/tui") {
				t.Error("the wglink-ui build (-tags ui) doesn't link the dashboard, internal/tui")
			}
		})
	}
}

// TestDefaultBinary builds wglink as "go install" does and reads the
// binary: the modules the go command recorded in it, and what its
// "wglink ui" says and exits with.
func TestDefaultBinary(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "wglink")
	goCmd(t, nil, "build", "-tags=", "-o", bin, "github.com/gureetk/wglink/cmd/wglink")
	info := goCmd(t, nil, "version", "-m", bin)
	deps := 0
	for _, line := range strings.Split(info, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && (f[0] == "dep" || f[0] == "=>") {
			deps++
			if _, ok := defaultModules[f[1]]; !ok {
				t.Errorf("the binary holds %s, which isn't one of the default build's modules", f[1])
			}
		}
	}
	if deps == 0 {
		t.Errorf("go version -m lists no modules:\n%s", info)
	}

	cmd := exec.Command(bin, "ui")
	cmd.Env = append(os.Environ(), "WGLINK_DIR=", "XDG_CONFIG_HOME="+t.TempDir())
	cmd.Dir = t.TempDir()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Errorf("wglink ui: %v, want exit status 1", err)
	}
	for _, want := range []string{
		`wglink: this build of wglink has no dashboard: "wglink ui" is in the wglink-ui build.` + "\n",
		"\n  go install -tags ui github.com/gureetk/wglink/cmd/wglink@",
	} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("wglink ui's stderr lacks %q:\n%s", want, stderr.String())
		}
	}
	if stdout.Len() > 0 || strings.Contains(stderr.String(), "panic") {
		t.Errorf("wglink ui printed:\nstdout: %s\nstderr: %s", stdout.String(), stderr.String())
	}
}
