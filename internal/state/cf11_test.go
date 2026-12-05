package state_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/state"
)

// TestCheckErrorsAreSanitised (CF-11): the names of networks and members
// in the state file can be any text, and Load's error quotes them. It
// quotes them through sanitize.Line, so a hostile name can't act on the
// terminal the error is printed to, or start a line of its own.
func TestCheckErrorsAreSanitised(t *testing.T) {
	for _, h := range nodetest.Hostile {
		t.Run(h.Name, func(t *testing.T) {
			name, _ := json.Marshal("MARK " + h.Text)
			for what, content := range map[string]string{
				"network": `{"version": 1, "networks": {` + string(name) + `: null}}`,
				"member":  `{"version": 1, "networks": {` + string(name) + `: {"iface": "wg-x", "members": {` + string(name) + `: null}}}}`,
			} {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, state.FileName), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
				_, err := state.Load(dir)
				if err == nil {
					t.Fatalf("%s: Load took a null entry", what)
				}
				msg := err.Error()
				if bad := nodetest.Inert(msg, false); bad != "" || !strings.Contains(msg, "MARK") {
					t.Errorf("%s: Load's error is %q (%s)", what, msg, bad)
				}
			}
		})
	}
}
