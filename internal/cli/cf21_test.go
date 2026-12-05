package cli

import (
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/state"
)

// CF-21: a plan whose only change is to forget members in the state file
// is a change: "plan --exit-code" says so, and "apply" makes it. Before, a
// node taken out of wglink.yaml was listed "forget only" above
// "Everything is up to date.", and apply stopped there.
func TestApplyForgetsANodeGoneFromTheInventory(t *testing.T) {
	dir, _ := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "pi", "--name", "lab")
	wg(t, dir, "apply", "--yes")
	// pi leaves lab, but keeps its interface, and then leaves wglink.yaml.
	wg(t, dir, "net", "leave", "lab", "pi")
	wg(t, dir, "apply", "--yes", "--node", "pve1", "--node", "nas")
	wg(t, dir, "node", "rm", "pi")

	out := wg(t, dir, "plan")
	for _, want := range []string{"- pi wg-lab   node removed from wglink.yaml (forget only)", "0 to create, 0 to change live, 0 to restart, 0 to remove. 1 to forget in the state file only.", `Run "wglink apply"`} {
		if !strings.Contains(out, want) {
			t.Errorf("plan lacks %q:\n%s", want, out)
		}
	}
	if _, err := runCLI("--dir", dir, "plan", "--exit-code"); code(err) != 2 {
		t.Errorf("plan --exit-code = %v, want 2", err)
	}
	out = wg(t, dir, "apply", "--yes")
	for _, want := range []string{"pi: no longer in wglink.yaml; forgot its wg-lab", "Done."} {
		if !strings.Contains(out, want) {
			t.Errorf("apply lacks %q:\n%s", want, out)
		}
	}
	st, err := state.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Networks["lab"].Members["pi"] != nil {
		t.Error("the state file still records pi")
	}
	if out := wg(t, dir, "plan"); !strings.Contains(out, "Everything is up to date.") {
		t.Errorf("plan after apply:\n%s", out)
	}
}
