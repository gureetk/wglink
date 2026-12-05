package config

import (
	"os"
	"path/filepath"
	"testing"
)

// CF-26: where the inventory came from.

// TestLocateSaysWhereItFound: Locate says which of Find's places it found
// the inventory in, so a command can say when it came from the working
// directory, which a downloaded project can fill.
func TestLocateSaysWhereItFound(t *testing.T) {
	dir := t.TempDir()
	write := func(d string) {
		t.Helper()
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, FileName), []byte("version: 1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("WGLINK_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "cfg"))
	work := filepath.Join(dir, "work")
	cfg := filepath.Join(dir, "cfg", "wglink")
	flag := filepath.Join(dir, "flag")
	env := filepath.Join(dir, "env")
	write(work)
	write(cfg)
	write(flag)
	write(env)
	t.Chdir(work)

	for _, tc := range []struct {
		name, flag, env string
		wantDir         string
		want            Source
	}{
		{"the working directory first", "", "", ".", FromWorkingDir},
		{"WGLINK_DIR before it", "", env, env, FromEnv},
		{"--dir before both", flag, env, flag, FromFlag},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("WGLINK_DIR", tc.env)
			got, src, err := Locate(tc.flag)
			if err != nil || got != tc.wantDir || src != tc.want {
				t.Errorf("Locate(%q) = %q, %v, %v; want %q, %v", tc.flag, got, src, err, tc.wantDir, tc.want)
			}
		})
	}
	// In the user's own directory, the working directory is the user's own.
	t.Chdir(cfg)
	if got, src, err := Locate(""); err != nil || got != "." || src != FromConfigDir {
		t.Errorf("Locate in the config directory = %q, %v, %v; want it, %v", got, src, err, FromConfigDir)
	}
	// Without an inventory in the working directory, the user's own.
	t.Chdir(dir)
	got, src, err := Locate("")
	if err != nil || got != cfg || src != FromConfigDir {
		t.Errorf("Locate in a directory without one = %q, %v, %v; want %q, %v", got, src, err, cfg, FromConfigDir)
	}
}
