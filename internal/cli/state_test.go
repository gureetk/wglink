package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// backups lists the copies "state rebuild" kept in dir, oldest name first.
func backups(t *testing.T, dir string) []string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, "wglink.state.json.*"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, n := range names {
		if strings.HasSuffix(n, ".bak") {
			out = append(out, filepath.Base(n))
		}
	}
	sort.Strings(out)
	return out
}

const backupName = `wglink\.state\.json\.\d{8}T\d{6}Z(\.\d+)?\.bak`

func TestStateRebuild(t *testing.T) {
	dir, _ := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	wg(t, dir, "apply", "--yes")
	path := filepath.Join(dir, "wglink.state.json")
	applied, _ := os.ReadFile(path)

	// The state file already says what the nodes have: nothing to keep.
	out := wg(t, dir, "state", "rebuild")
	for _, want := range []string{
		`network lab   wg-lab   10\.99\.0\.0/24   udp/51820\n`,
		`  pve1  10\.99\.0\.1  its config`,
		`  nas   10\.99\.0\.2  its config`,
		`Saved wglink\.state\.json\. Run "wglink plan"`,
	} {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("rebuild lacks %s:\n%s", want, out)
		}
	}
	if got := backups(t, dir); len(got) != 0 {
		t.Errorf("rebuild kept %v, though it changed nothing", got)
	}

	// A state file that is out of date is kept under a name with the time
	// in it (CF-08). Before, every rebuild wrote the old file over
	// wglink.state.json.bak, so a second rebuild lost the first's copy.
	stale := []string{`{"version": 1, "networks": {}}`, `{"version": 1, "networks": {"old": {"members": {}}}}`}
	var kept []string
	for i, old := range stale {
		if err := os.WriteFile(path, []byte(old), 0o644); err != nil {
			t.Fatal(err)
		}
		out = wg(t, dir, "state", "rebuild")
		m := regexp.MustCompile(`Saved wglink\.state\.json \(the file that was there is kept as (` + backupName + `)\)\. Run "wglink plan"`).FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("rebuild %d doesn't say where it kept the old file:\n%s", i+1, out)
		}
		kept = append(kept, m[1])
		if got := backups(t, dir); len(got) != i+1 {
			t.Fatalf("after rebuild %d the backups are %v", i+1, got)
		}
	}
	if kept[0] == kept[1] {
		t.Fatalf("both rebuilds kept the old file as %s", kept[0])
	}
	for i, name := range kept {
		if got, _ := os.ReadFile(filepath.Join(dir, name)); string(got) != stale[i] {
			t.Errorf("%s holds %q, want the file rebuild %d replaced: %q", name, got, i+1, stale[i])
		}
	}
	if _, err := os.Stat(path + ".bak"); err == nil {
		t.Error("rebuild still writes wglink.state.json.bak")
	}
	// The second rebuild merged: the network it didn't rebuild is still there.
	after, _ := os.ReadFile(path)
	if !strings.Contains(string(after), `"old"`) || !strings.Contains(string(after), `"lab"`) {
		t.Errorf("the state after the rebuilds:\n%s", after)
	}
	os.WriteFile(path, applied, 0o644)
	if out := wg(t, dir, "plan"); !strings.Contains(out, "Everything is up to date.") {
		t.Errorf("plan after rebuild:\n%s", out)
	}

	os.Remove(path)
	out = wg(t, dir, "state", "rebuild", "--net", "lab")
	if !strings.Contains(out, "Saved wglink.state.json. Run") {
		t.Errorf("rebuild without a state file:\n%s", out)
	}
	if got, _ := os.ReadFile(path); string(got) != string(applied) {
		t.Errorf("rebuild without a state file wrote\n%s\nwant what apply recorded:\n%s", got, applied)
	}
	wgErr(t, dir, "no network named ghost", "state", "rebuild", "--net", "ghost")
}

// TestStateRebuildAsksWhenANodeIsUnreachable (CF-08): rebuild shows what it
// would save and asks before it saves when it couldn't reach a node, says
// "unreachable" and why, and keeps what the state file has for the member.
// Before, it saved at once, and a network none of whose members answered
// was printed as "not set up on any member" and deleted from the state.
func TestStateRebuildAsksWhenANodeIsUnreachable(t *testing.T) {
	dir, fakes := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	wg(t, dir, "apply", "--yes")
	path := filepath.Join(dir, "wglink.state.json")
	applied, _ := os.ReadFile(path)
	fakes["nas"].Fail("ssh: connect to host nas port 22: Connection refused")

	shown := []string{
		`network lab   wg-lab   10\.99\.0\.0/24   udp/51820\n`,
		`  pve1  10\.99\.0\.1  its config`,
		`  nas   10\.99\.0\.2  the state file \(unreachable\)`,
		`unreachable: nas: .*Connection refused`,
		`A member on a node that can't be reached keeps what the state file has for it\.`,
		`Run rebuild again when the node is reachable`,
	}
	for _, c := range []struct {
		name, stdin string
		args        []string
		saved       bool
		want, not   string
	}{
		{name: "no answer", saved: false, want: `Save this as wglink\.state\.json\? \[y/N\] Nothing saved\.`, not: "Saved"},
		{name: "no", stdin: "n\n", saved: false, want: `Nothing saved\.`, not: "Saved"},
		{name: "yes", stdin: "y\n", saved: true, want: `Save this as wglink\.state\.json\? \[y/N\] \nSaved wglink\.state\.json \(the file that was there is kept as ` + backupName + `\)`, not: "Nothing saved"},
		{name: "--yes", args: []string{"--yes"}, saved: true, want: `Saved wglink\.state\.json \(the file that was there is kept as ` + backupName + `\)`, not: "Save this as"},
	} {
		t.Run(c.name, func(t *testing.T) {
			// A state file with something for rebuild to change: pve1's
			// record lacks the hash of its config.
			stale := regexp.MustCompile(`\s*"applied": "[^"]*",?`).ReplaceAllString(string(applied), "")
			stale = regexp.MustCompile(`,(\s*})`).ReplaceAllString(stale, "$1")
			if stale == string(applied) {
				t.Fatal("no applied hash in the state file")
			}
			if err := os.WriteFile(path, []byte(stale), 0o644); err != nil {
				t.Fatal(err)
			}
			for _, b := range backups(t, dir) {
				os.Remove(filepath.Join(dir, b))
			}
			out, err := runCLIIn(c.stdin, append([]string{"--dir", dir, "state", "rebuild"}, c.args...)...)
			if err != nil {
				t.Fatalf("state rebuild: %v\n%s", err, out)
			}
			for _, want := range append(shown, c.want) {
				if !regexp.MustCompile(want).MatchString(out) {
					t.Errorf("rebuild lacks %s:\n%s", want, out)
				}
			}
			if strings.Contains(out, c.not) || strings.Contains(out, "not set up") {
				t.Errorf("rebuild says %q or \"not set up\":\n%s", c.not, out)
			}
			got, _ := os.ReadFile(path)
			if c.saved == (string(got) == stale) {
				t.Errorf("saved = %v, and the state file is:\n%s", c.saved, got)
			}
			if n := len(backups(t, dir)); (n == 1) != c.saved || n > 1 {
				t.Errorf("saved = %v, and the backups are %v", c.saved, backups(t, dir))
			}
			if c.saved && !strings.Contains(string(got), `"applied"`) {
				t.Errorf("rebuild didn't record pve1 from its config:\n%s", got)
			}
		})
	}

	// Every member unreachable: the network keeps its record, to the byte.
	fakes["pve1"].Fail("ssh: connect to host pve1 port 22: No route to host")
	os.WriteFile(path, applied, 0o644)
	out := wg(t, dir, "state", "rebuild", "--yes")
	for _, want := range []string{
		`network lab   wg-lab   10\.99\.0\.0/24   udp/51820   kept as the state file has it: rebuild could use no member's config\n`,
		`  pve1  10\.99\.0\.1  the state file \(unreachable\)`,
		`  nas   10\.99\.0\.2  the state file \(unreachable\)`,
		`unreachable: nas: `,
		`unreachable: pve1: `,
		`Run rebuild again when the nodes are reachable`,
	} {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("rebuild lacks %s:\n%s", want, out)
		}
	}
	if got, _ := os.ReadFile(path); string(got) != string(applied) {
		t.Errorf("rebuild with no node reachable changed the state file:\n%s\nwas:\n%s", got, applied)
	}

	// And without a state file there is nothing to say about the network,
	// which isn't the same as "not set up".
	os.Remove(path)
	out = wg(t, dir, "state", "rebuild", "--yes")
	if !strings.Contains(out, "network lab   wg-lab   rebuild could use no member's config, and the state file has nothing for the network\n") || strings.Contains(out, "not set up") {
		t.Errorf("rebuild with no node reachable and no state file:\n%s", out)
	}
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
	out := wg(t, dir, "state", "rebuild", "--yes")
	// One peer's word is all there is, and the output says so.
	if !regexp.MustCompile(`  nas   10\.99\.0\.2  pve1's config alone, key too \(unreachable\)`).MatchString(out) {
		t.Errorf("rebuild doesn't say nas's key came from pve1's config alone:\n%s", out)
	}

	conf, _ := os.ReadFile(filepath.Join(fakes["pve1"].Dir, "wg-lab.conf"))
	edited := regexp.MustCompile(`(# nas\nPublicKey = )\S+`).ReplaceAllString(string(conf), "${1}not-a-key")
	fakes["pve1"].WriteFile("wg-lab.conf", edited)
	os.Remove(path)
	out = wg(t, dir, "state", "rebuild", "--yes")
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
//
// "state rebuild" is the way to recover, so it runs (CF-08): it says why
// the file can't be read, asks, keeps the file under another name and
// starts from what the nodes have. Before, it stopped with the same error
// as the others, whose advice was to move the file aside by hand.
func TestBadStateFile(t *testing.T) {
	dir, _ := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	wg(t, dir, "apply", "--yes")
	path := filepath.Join(dir, "wglink.state.json")
	applied, _ := os.ReadFile(path)
	for _, c := range []struct{ name, content, want string }{
		{"null member", `{"version": 1, "networks": {"lab": {"subnet": "10.99.0.0/24", "members": {"pve1": null}}}}`, "network lab, member pve1: null"},
		{"address without a subnet", `{"version": 1, "networks": {"lab": {"members": {"pve1": {"ip": "10.99.0.1"}}}}}`, "network lab, member pve1: ip 10.99.0.1 is set, but the network has no subnet"},
		{"IPv6 subnet", `{"version": 1, "networks": {"lab": {"subnet": "fd00:1:2::/64", "members": {}}}}`, "network lab: subnet fd00:1:2::/64 isn't IPv4"},
		{"interface name", `{"version": 1, "networks": {"lab": {"iface": "wg/../lab", "members": {}}}}`, "network lab: iface isn't a name an interface can have"},
		{"not JSON", `{"version": 1, "networks": {"lab": {"sub`, "unexpected EOF"},
		{"empty", ``, "EOF"},
		{"another version", `{"version": 2, "networks": {"lab": {"members": {}, "peers": []}}}`, "unknown field"},
		{"a later version", `{"version": 2, "networks": {}}`, "unsupported version 2 (this wglink reads version 1; a newer wglink may have written the file)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(c.content), 0o644); err != nil {
				t.Fatal(err)
			}
			for _, b := range backups(t, dir) {
				os.Remove(filepath.Join(dir, b))
			}
			for _, args := range [][]string{{"plan"}, {"net", "show", "lab"}, {"net", "list"}, {"status"}, {"apply", "--yes"}, {"state", "rebuild", "--net", "lab"}} {
				wgErr(t, dir, c.want, args...)
			}
			for _, args := range [][]string{{"plan"}, {"net", "show", "lab"}, {"net", "list"}, {"status"}, {"apply", "--yes"}} {
				wgErr(t, dir, `correct it, or run "wglink state rebuild", which keeps the file under another name`, args...)
			}
			// A rebuild of one network would keep the others' records,
			// which it can't read.
			wgErr(t, dir, `run "wglink state rebuild" without --net`, "state", "rebuild", "--net", "lab")
			if got, _ := os.ReadFile(path); string(got) != c.content {
				t.Fatalf("a command that refused the state file changed it:\n%s", got)
			}

			// Rebuild shows the error, and asks.
			out, err := runCLIIn("", "--dir", dir, "state", "rebuild")
			if err != nil {
				t.Fatalf("state rebuild: %v\n%s", err, out)
			}
			for _, want := range []string{
				"unreadable: " + path + ": ",
				c.want,
				"Rebuild starts without it, from what the nodes have, and keeps the file under another name.",
				"  pve1  10.99.0.1  its config",
				"Save this as wglink.state.json? [y/N] Nothing saved.",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("rebuild lacks %q:\n%s", want, out)
				}
			}
			if got, _ := os.ReadFile(path); string(got) != c.content || len(backups(t, dir)) != 0 {
				t.Fatalf("rebuild without an answer changed the state file or kept a copy (%v):\n%s", backups(t, dir), got)
			}

			out = wg(t, dir, "state", "rebuild", "--yes")
			m := regexp.MustCompile(`Saved wglink\.state\.json \(the file that was there is kept as (` + backupName + `)\)`).FindStringSubmatch(out)
			if m == nil {
				t.Fatalf("rebuild doesn't say where it kept the file:\n%s", out)
			}
			if got, _ := os.ReadFile(filepath.Join(dir, m[1])); string(got) != c.content {
				t.Errorf("%s holds %q, want the unreadable file", m[1], got)
			}
			if got, _ := os.ReadFile(path); string(got) != string(applied) {
				t.Errorf("rebuild wrote\n%s\nwant what apply had recorded:\n%s", got, applied)
			}
			if out := wg(t, dir, "plan"); !strings.Contains(out, "Everything is up to date.") {
				t.Errorf("plan after rebuild:\n%s", out)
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
		"   udp/51820   kept as the state file has it: rebuild could use no member's config\n",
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
	// Without it, there is nothing to record, and "not set up" would be
	// wrong: both members have a config.
	os.Remove(path)
	out = wg(t, dir, "state", "rebuild")
	for _, want := range []string{
		"network lab   wg-lab   rebuild could use no member's config, and the state file has nothing for the network\n",
		`problem: pve1's wg-lab config has no IPv4 Address, so rebuild didn't use it`,
		`problem: nas's wg-lab config has no IPv4 Address, so rebuild didn't use it`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rebuild lacks %s:\n%s", want, out)
		}
	}
	if strings.Contains(out, "not set up") {
		t.Errorf("rebuild says \"not set up\":\n%s", out)
	}
}

// TestStateRebuildNotSetUp: "not set up on any member" is for a network
// every member's node answered for, with no config.
func TestStateRebuildNotSetUp(t *testing.T) {
	dir, _ := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	out := wg(t, dir, "state", "rebuild")
	if !strings.Contains(out, "network lab   wg-lab   not set up on any member\n") {
		t.Errorf("rebuild of a network that was never applied:\n%s", out)
	}
}
