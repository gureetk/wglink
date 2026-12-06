//go:build integration

package integration

import (
	"strings"
	"testing"
)

// A follow-up of CF-21 and CF-07 with real WireGuard: apply forgets a
// member in the state file only where its plan lists it. charlie leaves
// lab, and its interface is already gone, as after a removal whose answer
// was lost. The plan with --node alpha lists nothing of charlie, so its
// apply keeps charlie's record; before, it dropped it all the same. The
// next plan without --node lists charlie as "forget only", and its apply
// forgets it.
func TestScopedApplyForgetsOnlyWhatThePlanShows(t *testing.T) {
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.addExecNode("charlie", 3)
	l.wglink("connect", "alpha", "bravo", "charlie", "--name", "lab")
	l.wglink("apply", "--yes")
	l.wglink("net", "leave", "lab", "charlie")
	l.mustOn("charlie", "sh", "-c", "wg-quick down wg-lab && rm /etc/wireguard/wg-lab.conf /etc/wireguard/wg-lab.key")
	recorded := func() bool { _, ok := l.addrs("lab")["charlie"]; return ok }

	const forget = "- charlie wg-lab   no longer a member of lab; its config is no longer on charlie (forget only)"
	out := l.wglink("plan", "--node", "alpha")
	if strings.Contains(out, "- charlie") || strings.Contains(out, "to forget") {
		t.Errorf("plan --node alpha lists charlie:\n%s", out)
	}
	out = l.wglink("apply", "--yes", "--node", "alpha")
	if !recorded() {
		t.Errorf("apply --node alpha forgot charlie in lab, which its plan doesn't list:\n%s", out)
	}

	out = l.wglink("plan")
	if !strings.Contains(out, forget) || !strings.Contains(out, "1 to forget in the state file only.") {
		t.Errorf("plan doesn't list %q:\n%s", forget, out)
	}
	out = l.wglink("apply", "--yes")
	if recorded() || !strings.Contains(out, "charlie: wg-lab is no longer there; forgot it") {
		t.Errorf("apply didn't forget charlie in lab:\n%s", out)
	}
	if out := l.wglink("plan"); !strings.Contains(out, "Everything is up to date.") {
		t.Errorf("plan after both applies:\n%s", out)
	}
	l.ping("bravo", l.addrs("lab")["alpha"])
}
