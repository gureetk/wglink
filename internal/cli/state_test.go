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
// no valid key for it. That is only for a member the state file doesn't
// know (CF-08): the lab's state file is lost here.
func TestStateRebuildKeyFromPeers(t *testing.T) {
	dir, fakes := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	wg(t, dir, "apply", "--yes")
	path := filepath.Join(dir, "wglink.state.json")
	fakes["nas"].Fail("ssh: connect to host nas port 22: Connection refused")
	os.Remove(path)
	out := wg(t, dir, "state", "rebuild")
	// One peer's word is all there is, and the output says so.
	if !regexp.MustCompile(`  nas   10\.99\.0\.2  pve1's config alone, key too \(unreachable\)`).MatchString(out) {
		t.Errorf("rebuild doesn't say nas's key came from pve1's config alone:\n%s", out)
	}

	conf, _ := os.ReadFile(filepath.Join(fakes["pve1"].Dir, "wg-lab.conf"))
	edited := regexp.MustCompile(`(# nas\nPublicKey = )\S+`).ReplaceAllString(string(conf), "${1}not-a-key")
	fakes["pve1"].WriteFile("wg-lab.conf", edited)
	os.Remove(path)
	out = wg(t, dir, "state", "rebuild")
	for _, want := range []string{
		`  nas   10\.99\.0\.2  pve1's config alone, no key \(unreachable\)`,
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

// TestBadStateFile (CF-09): a state file with a value wglink never records
// stops every command that reads it, with an error naming the network and
// member and saying how to recover. Before, a null member, or an address
// without a subnet, made plan and `net show` panic.
func TestBadStateFile(t *testing.T) {
	dir, _ := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	path := filepath.Join(dir, "wglink.state.json")
	for _, c := range []struct{ name, networks, want string }{
		{"null member", `"lab": {"subnet": "10.99.0.0/24", "members": {"pve1": null}}`, "network lab, member pve1: null"},
		{"address without a subnet", `"lab": {"members": {"pve1": {"ip": "10.99.0.1"}}}`, "network lab, member pve1: ip 10.99.0.1 is set, but the network has no subnet"},
		{"IPv6 subnet", `"lab": {"subnet": "fd00:1:2::/64", "members": {}}`, "network lab: subnet fd00:1:2::/64 isn't IPv4"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(`{"version": 1, "networks": {`+c.networks+`}}`), 0o644); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"plan"}, {"net", "show", "lab"}, {"net", "list"}, {"status"}, {"state", "rebuild"}} {
				wgErr(t, dir, c.want, args...)
				wgErr(t, dir, `move the file aside and run "wglink state rebuild"`, args...)
			}
		})
	}
}

// TestStateRebuildUnusableConfigs (CF-09): rebuild says why it didn't use a
// member's config, even when that leaves the network set up on no member.
func TestStateRebuildUnusableConfigs(t *testing.T) {
	dir, fakes := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab", "--ipv6")
	wg(t, dir, "apply", "--yes")
	for _, name := range []string{"pve1", "nas"} {
		conf, _ := os.ReadFile(filepath.Join(fakes[name].Dir, "wg-lab.conf"))
		ipv6Only := regexp.MustCompile(`(?m)^Address = \S+, (\S+)$`).ReplaceAllString(string(conf), "Address = $1")
		if ipv6Only == string(conf) {
			t.Fatalf("no Address line with two addresses on %s", name)
		}
		fakes[name].WriteFile("wg-lab.conf", ipv6Only)
	}
	// With the state file, the network keeps its record (CF-08).
	path := filepath.Join(dir, "wglink.state.json")
	applied, _ := os.ReadFile(path)
	out := wg(t, dir, "state", "rebuild")
	for _, want := range []string{
		"network lab   wg-lab   10.99.0.0/24, ",
		"  pve1  10.99.0.1  the state file (its config isn't usable)",
		`problem: pve1's wg-lab config has no IPv4 Address, so rebuild didn't use it`,
		`problem: nas's wg-lab config has no IPv4 Address, so rebuild didn't use it`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rebuild lacks %s:\n%s", want, out)
		}
	}
	if got, _ := os.ReadFile(path); string(got) != string(applied) {
		t.Errorf("rebuild changed the state file:\n%s", got)
	}
	// Without it, there is nothing to record.
	os.Remove(path)
	out = wg(t, dir, "state", "rebuild")
	for _, want := range []string{
		`network lab   wg-lab   not set up on any member`,
		`problem: pve1's wg-lab config has no IPv4 Address, so rebuild didn't use it`,
		`problem: nas's wg-lab config has no IPv4 Address, so rebuild didn't use it`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rebuild lacks %s:\n%s", want, out)
		}
	}
}
