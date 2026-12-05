package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/runner"
)

// Tests for CF-11: text from nodes and from the state file reaches the
// terminal only through the sanitiser. Each row of nodetest.Hostile goes
// in through each way a node or the state file has into wglink's output,
// followed by "MARK" so that the test also sees the text was shown, not
// dropped.

// shown runs wglink and returns all it printed: stdout, and the error as
// Main prints it on stderr.
func shown(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := runCLI(append([]string{"--dir", dir}, args...)...)
	if err != nil {
		var b bytes.Buffer
		printError(&b, err)
		out += b.String()
	}
	return out
}

// mustBeInert fails the test if out holds anything a terminal acts on, or
// lacks "MARK".
func mustBeInert(t *testing.T, what, out string) {
	t.Helper()
	if bad := nodetest.Inert(out, true); bad != "" {
		t.Errorf("%s printed %s:\n%q", what, bad, out)
	}
	if !strings.Contains(out, "MARK") {
		t.Errorf("%s doesn't show the text:\n%q", what, out)
	}
}

// oneLine fails the test unless out shows a name that held a newline on
// one line, with the newline as "\n": a name can't start a line of its own.
func oneLine(t *testing.T, what, text, out string) {
	t.Helper()
	if strings.Contains(text, "\n") && !strings.Contains(out, strings.ReplaceAll(text, "\n", `\n`)) {
		t.Errorf("%s doesn't show a name with a newline on one line:\n%s", what, out)
	}
}

// TestNodeErrorsAreSanitised: what a node prints on stderr reaches the
// terminal in plan's problems, status's list of unreachable nodes, status
// --json, and the error a command ends with.
func TestNodeErrorsAreSanitised(t *testing.T) {
	for _, h := range nodetest.Hostile {
		t.Run(h.Name, func(t *testing.T) {
			dir, fakes := fakeLab(t)
			wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
			wg(t, dir, "apply", "--yes")
			fakes["nas"].Fail("ssh: " + h.Text + " MARK")
			mustBeInert(t, "plan", shown(t, dir, "plan"))
			mustBeInert(t, "status", shown(t, dir, "status"))
			mustBeInert(t, "apply", shown(t, dir, "apply", "--yes"))
			out := shown(t, dir, "status", "--json")
			mustBeInert(t, "status --json", out)
			var v struct {
				Unreachable map[string]string `json:"unreachable"`
			}
			if err := json.Unmarshal([]byte(out), &v); err != nil || !strings.Contains(v.Unreachable["nas"], "MARK") {
				t.Errorf("status --json isn't JSON with the error: %v\n%s", err, out)
			}
		})
	}
}

// hostileNode writes an exec node that answers wglink's probe with text in
// its host name, OS and the name of an interface wglink marked as its own,
// and fails every other script with the text on stderr.
func hostileNode(t *testing.T, text string) string {
	t.Helper()
	dir := t.TempDir()
	payload := filepath.Join(dir, "payload")
	if err := os.WriteFile(payload, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
p='` + payload + `'
script=$(cat)
case $script in
*'Reports what wglink needs to know about this node'*)
	printf '@probe 1\n@hostname '; cat "$p"; printf ' MARK\n@uid 0\n@os '; cat "$p"; printf ' MARK\n'
	printf '@have wg\n@have wg-quick\n@have ip\n@have sha256sum\n@service none\n'
	printf '@managed MARK'; cat "$p"; printf ' lab\n'
	printf '@end\n' ;;
*) cat "$p" >&2; printf ' MARK\n' >&2; exit 1 ;;
esac
`
	exe := filepath.Join(dir, "hostile")
	if err := os.WriteFile(exe, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return exe
}

// TestProbedNamesAreSanitised: names and values a node's probe reports
// reach the terminal when a node is added, and in plan. A newline can't be
// sent in one, since it ends the probe's line.
func TestProbedNamesAreSanitised(t *testing.T) {
	for _, h := range nodetest.Hostile {
		if strings.Contains(h.Text, "\n") {
			continue
		}
		t.Run(h.Name, func(t *testing.T) {
			dir, _ := fakeLab(t)
			exe := hostileNode(t, h.Text)
			out := shown(t, dir, "node", "add", "evil", "--exec", exe, "--endpoint", "192.168.1.99")
			mustBeInert(t, "node add", out)
			wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
			wg(t, dir, "net", "join", "lab", "evil")
			mustBeInert(t, "plan", shown(t, dir, "plan"))
		})
	}
}

// TestGuestNamesAreSanitised: what Proxmox reports about guests reaches
// the terminal in discover's table and its list of guests left out.
func TestGuestNamesAreSanitised(t *testing.T) {
	for _, h := range nodetest.Hostile {
		t.Run(h.Name, func(t *testing.T) {
			dir, fakes := fakeLab(t)
			pve := fakes["pve1"]
			text, _ := json.Marshal(h.Text + " MARK")
			pve.WriteStub("pvesh_cluster_status", `[{"type":"node","name":"pve1","local":1}]`)
			pve.WriteStub("pvesh_cluster_resources", `[
				{"type":"lxc","vmid":101,"name":`+string(text)+`,"node":"pve1","status":"running"},
				{"type":"lxc","vmid":102,"name":"old","node":"pve1","status":`+string(text)+`},
				{"type":"qemu","vmid":201,"name":"win","node":"pve1","status":"running"}]`)
			pve.WriteStub("pvesh_nodes_pve1_lxc_101_interfaces", `[{"name":"eth0","inet":"192.168.1.101/24"}]`)
			pve.WriteStub("pvesh_nodes_pve1_qemu_201_agent_network-get-interfaces.err", h.Text+" MARK\n")
			out := shown(t, dir, "discover", "pve1")
			mustBeInert(t, "discover", out)
			oneLine(t, "discover", h.Text, out)
			out = shown(t, dir, "discover", "pve1", "--add")
			mustBeInert(t, "discover --add", out)
			oneLine(t, "discover --add", h.Text, out)
		})
	}
}

// TestStateNamesAreSanitised: names in the state file reach the terminal
// in plan's removals and in the error Load gives for a bad entry.
func TestStateNamesAreSanitised(t *testing.T) {
	for _, h := range nodetest.Hostile {
		t.Run(h.Name, func(t *testing.T) {
			dir, _ := fakeLab(t)
			name, _ := json.Marshal(h.Text + " MARK")
			// A network wglink.yaml no longer has, with a member named by
			// the text: plan removes it.
			state := `{"version": 1, "networks": {"gone": {"iface": "wg-gone", "subnet": "10.98.0.0/24", "port": 51900,
				"members": {` + string(name) + `: {"ip": "10.98.0.1"}}}}}`
			if err := os.WriteFile(filepath.Join(dir, "wglink.state.json"), []byte(state), 0o644); err != nil {
				t.Fatal(err)
			}
			out := shown(t, dir, "plan")
			mustBeInert(t, "plan", out)
			oneLine(t, "plan", h.Text, out)
			// An interface named by the text: Load refuses the file (CF-08),
			// and its error doesn't repeat the name.
			state = `{"version": 1, "networks": {"gone": {"iface": ` + string(name) + `, "subnet": "10.98.0.0/24", "port": 51900, "members": {}}}}`
			if err := os.WriteFile(filepath.Join(dir, "wglink.state.json"), []byte(state), 0o644); err != nil {
				t.Fatal(err)
			}
			out = shown(t, dir, "plan")
			if bad := nodetest.Inert(out, true); bad != "" {
				t.Errorf("plan with a bad interface name in the state file printed %s:\n%q", bad, out)
			}
			if !strings.Contains(out, "network gone: iface isn't a name an interface can have") || strings.Contains(out, "MARK") {
				t.Errorf("plan with a bad interface name in the state file:\n%q", out)
			}
			// A null member: Load refuses the file, naming it.
			state = `{"version": 1, "networks": {` + string(name) + `: {"iface": "wg-x", "members": {` + string(name) + `: null}}}}`
			if err := os.WriteFile(filepath.Join(dir, "wglink.state.json"), []byte(state), 0o644); err != nil {
				t.Fatal(err)
			}
			out = shown(t, dir, "plan")
			mustBeInert(t, "plan with a bad state file", out)
			oneLine(t, "plan with a bad state file", h.Text, out)
		})
	}
}

// TestPrintersAreSanitised: the CLI's own printers sanitise what they are
// given, whatever has or hasn't been sanitised before: the error a
// command ends with, table cells, and JSON.
func TestPrintersAreSanitised(t *testing.T) {
	for _, h := range nodetest.Hostile {
		t.Run(h.Name, func(t *testing.T) {
			x := "MARK " + h.Text
			var b bytes.Buffer
			printError(&b, errors.New(x))
			mustBeInert(t, "printError", b.String())
			b.Reset()
			table(&b, "NAME STATE", [][]string{{x, x}})
			mustBeInert(t, "table", b.String())
			oneLine(t, "table", h.Text, b.String())
			b.Reset()
			if err := writeJSON(&b, map[string]string{x: x}); err != nil {
				t.Fatal(err)
			}
			mustBeInert(t, "writeJSON", b.String())
			var back map[string]string
			if err := json.Unmarshal(b.Bytes(), &back); err != nil || len(back) != 1 {
				t.Errorf("writeJSON's output doesn't read back: %v\n%s", err, b.String())
			}
		})
	}
}

// TestLocalStatusIsSanitised: a peer's name in a config on the machine
// itself reaches status --local and its JSON through the sanitiser. Since
// CF-03 the node script passes on only names of lower-case letters, digits
// and "-", so the name here comes from a node that doesn't run the scripts
// as sent, such as one whoever controls it has changed.
func TestLocalStatusIsSanitised(t *testing.T) {
	for _, h := range nodetest.Hostile {
		if strings.ContainsAny(h.Text, "\n\x00") {
			continue // can't be in a config line
		}
		t.Run(h.Name, func(t *testing.T) {
			dir, fakes := fakeLab(t)
			wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
			wg(t, dir, "apply", "--yes")
			f := fakes["pve1"]
			saved := localNode
			t.Cleanup(func() { localNode = saved })
			localNode = node.Node{Runner: rewriting{f.Runner(), "|[Peer]\n|# nas\n", "|[Peer]\n|# MARK " + h.Text + "\n"}, Dir: f.Dir}
			mustBeInert(t, "status --local", shown(t, dir, "status", "--local", "--no-ping"))
			out := shown(t, dir, "status", "--local", "--no-ping", "--json")
			mustBeInert(t, "status --local --json", out)
			var got localOut
			if err := json.Unmarshal([]byte(out), &got); err != nil || len(got.Interfaces) != 1 || len(got.Interfaces[0].Peers) != 1 {
				t.Fatalf("%v\n%s", err, out)
			}
			if name := got.Interfaces[0].Peers[0].Name; nodetest.Inert(name, false) != "" || !strings.HasPrefix(name, "MARK") {
				t.Errorf("the JSON gives the peer's name as %q", name)
			}
		})
	}
}

// rewriting is a node that replaces old with new in all it prints.
type rewriting struct {
	runner.Runner
	old, new string
}

func (r rewriting) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	out, err := r.Runner.Run(ctx, argv, stdin)
	return bytes.ReplaceAll(out, []byte(r.old), []byte(r.new)), err
}
