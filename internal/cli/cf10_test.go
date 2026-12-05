package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/node"
)

// CF-10 through the command: --exit-code for a network of one member, a
// repeated --net, and what the JSON says of a member and of this machine.

func TestStatusExitCodeOfAOneMemberNetwork(t *testing.T) {
	dir, fakes := fakeLab(t)
	wg(t, dir, "net", "create", "solo")
	wg(t, dir, "net", "join", "solo", "pve1")
	wg(t, dir, "apply", "--yes")
	if out, err := runCLI("--dir", dir, "status", "--exit-code"); err != nil {
		t.Errorf("status --exit-code = %v, want 0:\n%s", err, out)
	}
	// Before, a network of one member has no link, so --exit-code
	// passed with its node unreachable.
	fakes["pve1"].Fail("ssh: connect to host pve1 port 22: Connection refused")
	out, err := runCLI("--dir", dir, "status", "--exit-code")
	if code(err) != 2 || !strings.Contains(out, "No links yet: a network needs two members. Couldn't reach pve1.") {
		t.Errorf("status --exit-code with pve1 unreachable = %v\n%s", err, out)
	}
}

func TestStatusNetTwice(t *testing.T) {
	dir, _ := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	wg(t, dir, "apply", "--yes")
	if out := wg(t, dir, "status", "--no-ping", "--net", "lab", "--net", "lab"); strings.Count(out, "network lab") != 1 {
		t.Errorf("status --net lab --net lab:\n%s", out)
	}
	var got statusOut
	if err := json.Unmarshal([]byte(wg(t, dir, "status", "--json", "--no-ping", "--net", "lab,lab")), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Networks) != 1 {
		t.Errorf("networks = %+v", got.Networks)
	}
}

func TestStatusJSONNotesAndPending(t *testing.T) {
	dir, fakes := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	wg(t, dir, "apply", "--yes")
	fakes["nas"].SetLink("wg-lab", "veth")
	// A change pve1 waits to confirm, with no timer to undo it.
	fakes["pve1"].WriteFile(".wg-lab.pending", "")

	var got statusOut
	if err := json.Unmarshal([]byte(wg(t, dir, "status", "--json", "--no-ping")), &got); err != nil {
		t.Fatal(err)
	}
	m := got.Networks[0].Members
	if m[0].Node != "pve1" || m[0].State != "up" || m[0].Pending != "stale" || m[0].Note != "" || m[0].Drift {
		t.Errorf("pve1 = %+v", m[0])
	}
	if m[1].Node != "nas" || m[1].State != "down" || m[1].Pending != "" || m[1].Note != "wg-lab there is a link that isn't WireGuard" {
		t.Errorf("nas = %+v", m[1])
	}
	if l := got.Networks[0].Links[0]; l.State != "missing" || l.Note != "wg-lab on nas is a link that isn't WireGuard" {
		t.Errorf("link = %+v", l)
	}
}

func TestStatusLocalJSON(t *testing.T) {
	dir, fakes := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	wg(t, dir, "apply", "--yes")
	f := fakes["pve1"]
	f.SetUp("wg@x", false)
	saved := localNode
	t.Cleanup(func() { localNode = saved })
	localNode = node.Node{Runner: f.Runner(), Dir: f.Dir}

	read := func() localOut {
		t.Helper()
		out, _ := runCLI("--dir", dir, "status", "--local", "--json")
		var got localOut
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return got
	}
	got := read()
	if got.ListFailed || len(got.Interfaces) != 2 || got.Interfaces[1].Name != "wg@x" || got.Interfaces[1].Up ||
		!strings.HasPrefix(got.Interfaces[1].Note, "not read: ") {
		t.Errorf("json = %+v", got)
	}
	if _, err := runCLI("--dir", dir, "status", "--local", "--exit-code"); code(err) != 2 {
		t.Errorf("status --local --exit-code with an interface not read = %v, want 2", err)
	}
	f.WriteStub("cant-list", "")
	if got := read(); !got.ListFailed || len(got.Interfaces) != 1 || got.Interfaces[0].Name != "wg-lab" {
		t.Errorf("json without wg's list = %+v", got)
	}
}
