package cli

import (
	"io"
	"path/filepath"
	"strings"
	"testing"
)

// The Stage 4 sign-off's suggestion 9: with only exports left, plan listed
// a "!" line that asks for an export and ended "Everything is up to date.",
// and "plan --exit-code" exited 0, because Plan.Empty counts only what
// apply changes. Now the last line says what is left, and --exit-code
// exits 2 for it, as for a change. apply still has nothing to do.
func TestPlanWithOnlyExportsLeft(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, dir string) // leaves one export and nothing for apply
		then  func(t *testing.T, dir string) // does that export
	}{
		{"a device without a key yet", func(t *testing.T, dir string) {
			wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
			wg(t, dir, "node", "add", "phone", "--manual")
			wg(t, dir, "net", "join", "lab", "phone")
			wg(t, dir, "apply", "--yes")
		}, func(t *testing.T, dir string) {
			wg(t, dir, "export", "lab", "phone", "-o", filepath.Join(t.TempDir(), "phone.conf"))
			wg(t, dir, "apply", "--yes")
		}},
		{"a device's other network after --new-key", func(t *testing.T, dir string) {
			wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
			wg(t, dir, "connect", "pve1", "pi", "--name", "road")
			wg(t, dir, "node", "add", "phone", "--manual")
			wg(t, dir, "net", "join", "lab", "phone")
			wg(t, dir, "net", "join", "road", "phone")
			wg(t, dir, "apply", "--yes")
			tmp := t.TempDir()
			wg(t, dir, "export", "lab", "phone", "-o", filepath.Join(tmp, "lab.conf"))
			wg(t, dir, "export", "road", "phone", "-o", filepath.Join(tmp, "road.conf"))
			wg(t, dir, "apply", "--yes")
			wg(t, dir, "export", "lab", "phone", "--new-key", "-o", filepath.Join(tmp, "lab.conf"))
			wg(t, dir, "apply", "--yes")
		}, func(t *testing.T, dir string) {
			wg(t, dir, "export", "road", "phone", "-o", filepath.Join(t.TempDir(), "road.conf"))
			wg(t, dir, "apply", "--yes")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := fakeLab(t)
			tc.setup(t, dir)
			plan, err := runCLI("--dir", dir, "plan")
			if err != nil || !strings.Contains(plan, "\n  ! phone ") || strings.Contains(plan, "Everything is up to date.") ||
				!strings.HasSuffix(plan, "\nNothing for apply to change; 1 manual config to export.\n") {
				t.Errorf("plan: %v\n%s", err, plan)
			}
			if _, err := runCLI("--dir", dir, "plan", "--exit-code"); code(err) != 2 {
				t.Errorf("plan --exit-code: %v, want exit status 2", err)
			}
			// apply has nothing to do, and says so the same way.
			out, err := runCLITo(io.Discard, "--dir", dir, "apply", "--yes")
			if err != nil || strings.Contains(out, "Done.") {
				t.Errorf("apply: %v\n%s", err, out)
			}

			tc.then(t, dir)
			if plan := wg(t, dir, "plan"); !strings.HasSuffix(plan, "\nEverything is up to date.\n") {
				t.Errorf("plan after the export:\n%s", plan)
			}
			if _, err := runCLI("--dir", dir, "plan", "--exit-code"); code(err) != 0 {
				t.Errorf("plan --exit-code after the export: %v", err)
			}
		})
	}
}
