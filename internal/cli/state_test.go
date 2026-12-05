package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestStateRebuild(t *testing.T) {
	dir, _ := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	wg(t, dir, "apply", "--yes")
	before, _ := os.ReadFile(filepath.Join(dir, "wglink.state.json"))

	out := wg(t, dir, "state", "rebuild")
	for _, want := range []string{
		`network lab   wg-lab   10\.99\.0\.0/24   udp/51820`,
		`  pve1  10\.99\.0\.1  its config`,
		`  nas   10\.99\.0\.2  its config`,
		`Saved wglink\.state\.json \(the old one is wglink\.state\.json\.bak\)`,
	} {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("rebuild lacks %s:\n%s", want, out)
		}
	}
	if bak, _ := os.ReadFile(filepath.Join(dir, "wglink.state.json.bak")); string(bak) != string(before) {
		t.Error("the old state wasn't kept")
	}
	if out := wg(t, dir, "plan"); !strings.Contains(out, "Everything is up to date.") {
		t.Errorf("plan after rebuild:\n%s", out)
	}

	os.Remove(filepath.Join(dir, "wglink.state.json"))
	out = wg(t, dir, "state", "rebuild", "--net", "lab")
	if !strings.Contains(out, "Saved wglink.state.json. Run") {
		t.Errorf("rebuild without a state file:\n%s", out)
	}
	wgErr(t, dir, "no network named ghost", "state", "rebuild", "--net", "ghost")
}

// TestStateRebuildKeyFromPeers: rebuild says when an unreachable member's
// key comes from its peers, and when it records none because a peer gives
// no valid key for it.
func TestStateRebuildKeyFromPeers(t *testing.T) {
	dir, fakes := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	wg(t, dir, "apply", "--yes")
	fakes["nas"].Fail("ssh: connect to host nas port 22: Connection refused")
	out := wg(t, dir, "state", "rebuild")
	if !regexp.MustCompile(`  nas   10\.99\.0\.2  its peers' configs, key too \(unreachable\)`).MatchString(out) {
		t.Errorf("rebuild doesn't say nas's key came from its peers:\n%s", out)
	}

	conf, _ := os.ReadFile(filepath.Join(fakes["pve1"].Dir, "wg-lab.conf"))
	edited := regexp.MustCompile(`(# nas\nPublicKey = )\S+`).ReplaceAllString(string(conf), "${1}not-a-key")
	fakes["pve1"].WriteFile("wg-lab.conf", edited)
	out = wg(t, dir, "state", "rebuild")
	for _, want := range []string{
		`  nas   10\.99\.0\.2  its peers' configs, no key \(unreachable\)`,
		`problem: nas: pve1's config gives it no valid key, so rebuild recorded no key for it`,
	} {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("rebuild lacks %s:\n%s", want, out)
		}
	}
	if strings.Contains(out, "not-a-key") {
		t.Errorf("rebuild printed the bad key:\n%s", out)
	}
}
