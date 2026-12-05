package runner_test

import (
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/runner"
)

// TestExitErrorIsSanitised (CF-11): an ExitError shows the command's
// stderr, which comes from the node, through sanitize.Text, and keeps the
// raw text in Stderr.
func TestExitErrorIsSanitised(t *testing.T) {
	for _, h := range nodetest.Hostile {
		e := &runner.ExitError{Target: "ssh root@pve1", Code: 1, Stderr: "MARK " + h.Text}
		if bad := nodetest.Inert(e.Error(), true); bad != "" || !strings.Contains(e.Error(), "MARK") {
			t.Errorf("%s: Error() = %q (%s)", h.Name, e.Error(), bad)
		}
		if e.Stderr != "MARK "+h.Text {
			t.Errorf("%s: Stderr changed", h.Name)
		}
	}
}
