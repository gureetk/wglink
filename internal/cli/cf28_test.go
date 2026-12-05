package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/node"
)

// CF-28: discover gives a guest whose name is taken the name with its VM ID
// after it, but didn't check that that one was free, and --add replaced a
// node that had it. Now it counts on until a name is free, and --add never
// replaces a node.
func TestDiscoverCollidingGuestNames(t *testing.T) {
	dir, fakes := fakeLab(t)
	wg(t, dir, "node", "add", "web", "--ssh", "root@web.lan")
	wg(t, dir, "node", "add", "web-101", "--ssh", "root@web-101.lan", "--endpoint", "192.168.1.99")
	pve := fakes["pve1"]
	pve.WriteStub("pvesh_cluster_status", `[{"type":"node","name":"pve1","local":1}]`)
	pve.WriteStub("pvesh_cluster_resources", `[
		{"type":"lxc","vmid":101,"name":"web","node":"pve1","status":"running"},
		{"type":"lxc","vmid":102,"name":"web","node":"pve1","status":"running"},
		{"type":"lxc","vmid":103,"name":"web-101","node":"pve1","status":"running"},
		{"type":"lxc","vmid":104,"name":"web-101-2","node":"pve1","status":"running"}]`)
	for _, id := range []string{"101", "102", "103", "104"} {
		pve.WriteStub("pvesh_nodes_pve1_lxc_"+id+"_interfaces", `[{"name":"eth0","inet":"192.168.1.`+id+`/24"}]`)
	}
	before, err := os.ReadFile(filepath.Join(dir, "wglink.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	out := wg(t, dir, "discover", "pve1", "--add")
	for _, want := range []string{
		`101 +lxc +web +running +192\.168\.1\.101 +web-101-2 \(added\)`, // web and web-101 are taken
		`102 +lxc +web +running +192\.168\.1\.102 +web-102 \(added\)`,
		`103 +lxc +web-101 +running +192\.168\.1\.103 +web-101-103 \(added\)`,
		`104 +lxc +web-101-2 +running +192\.168\.1\.104 +web-101-2-104 \(added\)`, // the first guest has web-101-2 by now
	} {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("discover lacks %s:\n%s", want, out)
		}
	}
	inv := load(t, dir)
	if n := inv.Nodes["web-101"]; n == nil || n.SSH == "" || n.PCT != nil || n.Endpoint.Host != "192.168.1.99" {
		t.Errorf("web-101 was replaced: %+v", n)
	}
	if n := inv.Nodes["web"]; n == nil || n.SSH == "" || n.PCT != nil {
		t.Errorf("web was replaced: %+v", n)
	}
	for name, vmid := range map[string]int{"web-101-2": 101, "web-102": 102, "web-101-103": 103, "web-101-2-104": 104} {
		if n := inv.Nodes[name]; n == nil || n.PCT == nil || n.PCT.VMID != vmid || n.PCT.Via != "pve1" {
			t.Errorf("%s = %+v", name, n)
		}
	}
	// The nodes that were there are as they were, text and all.
	const kept = "  web:\n    ssh: root@web.lan\n  web-101:\n    ssh: root@web-101.lan\n    endpoint: 192.168.1.99\n"
	after, _ := os.ReadFile(filepath.Join(dir, "wglink.yaml"))
	if !strings.Contains(string(before), kept) || !strings.Contains(string(after), kept) {
		t.Errorf("wglink.yaml:\n%s\nbefore:\n%s", after, before)
	}
}

// A long name is cut short to leave room for the VM ID and the number, and
// stays a valid node name.
func TestGuestNameStaysValid(t *testing.T) {
	long := strings.Repeat("a", 32)
	taken := map[string]bool{long: true}
	g := guestFor(long, 4242)
	for _, want := range []string{strings.Repeat("a", 27) + "-4242", strings.Repeat("a", 25) + "-4242-2", strings.Repeat("a", 25) + "-4242-3"} {
		got := guestName(g, taken)
		if got != want || len(got) > 32 || !regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`).MatchString(got) {
			t.Fatalf("guestName = %q, want %q", got, want)
		}
		taken[got] = true
	}
	// A name cut just after a hyphen loses it, rather than end in two.
	taken = map[string]bool{"abcdefghijklmnopqrst-wxyz": true}
	if got := guestName(guestFor("abcdefghijklmnopqrst-wxyz", 1234567890), taken); got != "abcdefghijklmnopqrst-1234567890" {
		t.Errorf("guestName = %q", got)
	}
}

func guestFor(name string, vmid int) node.Guest {
	return node.Guest{Type: "lxc", VMID: vmid, Name: name, Status: "running"}
}
