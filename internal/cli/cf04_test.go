package cli

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/state"
)

// CF-04, decision D3: two wglink commands against one inventory directory.
// A command that changes nodes or the state file takes the lock, reads
// wglink.yaml and the state file again and stops if either changed since
// its plan; a command that edits wglink.yaml holds the lock from its read
// to its write. The lock isn't held while a command waits at its prompt.

// running is a wglink command started by start, which goes on while the
// test does something else.
type running struct {
	t    *testing.T
	mu   sync.Mutex
	out  bytes.Buffer
	in   *io.PipeWriter
	done chan error
}

func (r *running) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.out.Write(p)
}

func (r *running) output() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.out.String()
}

// start runs wglink with a stdin the test writes to when it chooses, as a
// person at a prompt does.
func start(t *testing.T, args ...string) *running {
	t.Helper()
	pr, pw := io.Pipe()
	r := &running{t: t, in: pw, done: make(chan error, 1)}
	root := newRoot("v1.2.3")
	root.SetOut(r)
	root.SetErr(io.Discard)
	root.SetIn(pr)
	root.SetArgs(append([]string{}, args...))
	go func() { r.done <- root.Execute() }()
	t.Cleanup(func() { pw.Close() })
	return r
}

// shows waits until the command has printed text.
func (r *running) shows(text string) {
	r.t.Helper()
	for begin := time.Now(); !strings.Contains(r.output(), text); time.Sleep(2 * time.Millisecond) {
		if time.Since(begin) > 60*time.Second {
			r.t.Fatalf("the command never printed %q:\n%s", text, r.output())
		}
	}
}

// answer types a line at the command's prompt and waits for it to end.
func (r *running) answer(line string) error {
	r.t.Helper()
	if _, err := io.WriteString(r.in, line+"\n"); err != nil {
		r.t.Fatal(err)
	}
	return r.wait()
}

func (r *running) wait() error {
	r.t.Helper()
	select {
	case err := <-r.done:
		return err
	case <-time.After(120 * time.Second):
		r.t.Fatalf("the command didn't end:\n%s", r.output())
		return nil
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The finding's scenario, with the real commands: operator A runs apply and
// leaves it at "Apply these changes?". Operator B rotates the network's
// keys. A answers yes.
func TestApplyAtItsPromptWhileAnotherCommandRuns(t *testing.T) {
	dir, fakes := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	wg(t, dir, "apply", "--yes")
	wg(t, dir, "net", "join", "lab", "pi")

	a := start(t, "--dir", dir, "apply")
	a.shows("Apply these changes?")
	// The prompt holds no lock: B isn't kept waiting, or turned away.
	out := wg(t, dir, "rotate", "lab", "--yes")
	if !strings.Contains(out, "pve1: made a new key for wg-lab") || !strings.Contains(out, "Done.") {
		t.Fatalf("rotate while an apply waits at its prompt:\n%s", out)
	}
	stateB := readFile(t, filepath.Join(dir, state.FileName))
	nasB := readFile(t, filepath.Join(fakes["nas"].Dir, "wg-lab.conf"))

	err := a.answer("y")
	if err == nil || !strings.Contains(err.Error(), state.FileName+" changed since this command read it") || !strings.Contains(err.Error(), "run the command again") {
		t.Errorf("apply answered after the rotate: err = %v\n%s", err, a.output())
	}
	if strings.Contains(a.output(), "Done.") {
		t.Errorf("the stale apply says it is done:\n%s", a.output())
	}
	if got := readFile(t, filepath.Join(dir, state.FileName)); got != stateB {
		t.Errorf("the stale apply saved its state over the rotate's:\n%s\nwant:\n%s", got, stateB)
	}
	if got := readFile(t, filepath.Join(fakes["nas"].Dir, "wg-lab.conf")); got != nasB {
		t.Errorf("the stale apply wrote nas's config with the keys from before the rotate:\n%s\nwant:\n%s", got, nasB)
	}
	if out := wg(t, dir, "plan"); !strings.Contains(out, "Everything is up to date.") {
		t.Errorf("plan after both:\n%s", out)
	}

	// The same with wglink.yaml: edited while apply waits.
	wg(t, dir, "net", "set", "lab", "--keepalive", "25")
	a = start(t, "--dir", dir, "apply")
	a.shows("Apply these changes?")
	wg(t, dir, "net", "set", "lab", "--keepalive", "30")
	err = a.answer("y")
	if err == nil || !strings.Contains(err.Error(), config.FileName+" changed since this command read it") {
		t.Errorf("apply answered after an inventory edit: err = %v\n%s", err, a.output())
	}
	if conf := readFile(t, filepath.Join(fakes["nas"].Dir, "wg-lab.conf")); strings.Contains(conf, "PersistentKeepalive") {
		t.Errorf("the stale apply wrote a config:\n%s", conf)
	}
	// Run again, it applies what is there now.
	if out := wg(t, dir, "apply", "--yes"); !strings.Contains(out, "Done.") {
		t.Errorf("apply again:\n%s", out)
	}
	if conf := readFile(t, filepath.Join(fakes["nas"].Dir, "wg-lab.conf")); !strings.Contains(conf, "PersistentKeepalive = 30") {
		t.Errorf("nas after the second apply:\n%s", conf)
	}
}

// Every command that edits wglink.yaml takes the lock before it reads the
// file. While another command holds it, such as an apply at work on the
// nodes, an edit is refused, with the file as it was. Commands that only
// read go on.
func TestInventoryEditsTakeTheLock(t *testing.T) {
	dir, _ := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	wg(t, dir, "node", "add", "phone", "--manual")
	path := filepath.Join(dir, config.FileName)
	before := readFile(t, path)

	edits := [][]string{
		{"node", "add", "late", "--ssh", "root@192.168.1.99", "--no-check"},
		{"node", "rm", "pi"},
		{"connect", "nas", "pi", "--name", "other"},
		{"net", "create", "empty"},
		{"net", "join", "lab", "pi"},
		{"net", "leave", "lab", "nas"},
		{"net", "set", "lab", "--mtu", "1380"},
		{"net", "rm", "lab"},
		{"ip", "lab", "nas", ".10"},
		{"routes", "lab", "nas", "192.168.50.0/24"},
	}
	unlock, err := state.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range edits {
		wgErr(t, dir, "another wglink is changing "+dir, args...)
		if got := readFile(t, path); got != before {
			t.Fatalf("wglink %s changed wglink.yaml without the lock:\n%s", strings.Join(args, " "), got)
		}
	}
	// Commands that only read take no lock.
	for _, args := range [][]string{{"node", "list"}, {"net", "list"}, {"net", "show", "lab"}, {"plan"}, {"status"}} {
		wg(t, dir, args...)
	}
	unlock()

	// A command that fails for its own reasons gives the lock back.
	wgErr(t, dir, "isn't in lab", "net", "leave", "lab", "pi")
	wgErr(t, dir, "no network named ghost", "net", "set", "ghost", "--mtu", "1380")
	for _, args := range [][]string{edits[0], edits[4], edits[6], edits[8], edits[9]} {
		wg(t, dir, args...)
	}
	inv := load(t, dir)
	if inv.Nodes["late"] == nil || inv.Networks["lab"].MTU != 1380 || len(inv.Networks["lab"].Members) != 3 {
		t.Errorf("after the edits: %+v", inv.Networks["lab"])
	}
	if unlock, err := state.Lock(dir); err != nil {
		t.Errorf("an edit kept the lock: %v", err)
	} else {
		unlock()
	}

	// export with the lock taken: after its plan it finds the lock held,
	// stores nothing and saves no key.
	file := filepath.Join(t.TempDir(), "phone.conf")
	wg(t, dir, "net", "join", "lab", "phone")
	wg(t, dir, "apply", "--yes")
	before = readFile(t, path)
	unlock, err = state.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	wgErr(t, dir, "another wglink is changing "+dir, "export", "lab", "phone", "-o", file)
	unlock()
	if got := readFile(t, path); got != before {
		t.Errorf("a refused export changed wglink.yaml:\n%s", got)
	}
	if _, err := os.Stat(file); err == nil {
		t.Errorf("a refused export wrote %s", file)
	}
}

// Many edits at once: each either is saved or is told another wglink is at
// work. None is lost under another one's write, which is what happened
// when two commands read the same file and each wrote its own version.
func TestEditsAtOnceLoseNothing(t *testing.T) {
	dir := newInventory(t)
	const n = 24
	var wg2 sync.WaitGroup
	saved := make([]bool, n)
	for i := range n {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			name := fmt.Sprintf("node%d", i)
			for range 2000 {
				_, err := runCLI("--dir", dir, "node", "add", name, "--ssh", "root@192.168.2."+fmt.Sprint(i+1), "--no-check")
				if err == nil {
					saved[i] = true
					return
				}
				if !strings.Contains(err.Error(), "another wglink is changing") {
					t.Errorf("node add %s: %v", name, err)
					return
				}
				time.Sleep(time.Millisecond)
			}
		}()
	}
	wg2.Wait()
	inv := load(t, dir)
	for i, ok := range saved {
		name := fmt.Sprintf("node%d", i)
		switch {
		case !ok:
			t.Errorf("%s never got the lock", name)
		case inv.Nodes[name] == nil:
			t.Errorf("wglink said it added %s, and another edit's write lost it", name)
		}
	}
}

// discover --add reads wglink.yaml, asks the Proxmox host about its guests,
// which takes a while and holds no lock, and then saves. If the file
// changed in between, it saves nothing over it.
func TestDiscoverAddAfterTheInventoryChanged(t *testing.T) {
	dir, fakes := fakeLab(t)
	pve := fakes["pve1"]
	pve.WriteStub("pvesh_cluster_status", `[{"type":"node","name":"pve1","local":1}]`)
	pve.WriteStub("pvesh_cluster_resources", `[{"type":"lxc","vmid":101,"name":"web","node":"pve1","status":"running"}]`)
	pve.WriteStub("pvesh_nodes_pve1_lxc_101_interfaces", `[{"name":"eth0","inet":"192.168.1.101/24"}]`)

	hold := pve.Hold("pvesh")
	d := start(t, "--dir", dir, "discover", "pve1", "--add")
	hold.Reached()
	// The lock is free while discover waits for the host.
	wg(t, dir, "node", "add", "late", "--ssh", "root@192.168.1.99", "--no-check")
	hold.Release()
	err := d.wait()
	if err == nil || !strings.Contains(err.Error(), "wglink.yaml changed while this command ran") || !strings.Contains(err.Error(), "run the command again") {
		t.Errorf("discover --add after an edit: err = %v\n%s", err, d.output())
	}
	inv := load(t, dir)
	if inv.Nodes["late"] == nil {
		t.Error("discover --add saved its older copy of wglink.yaml over the node added meanwhile")
	}
	if inv.Nodes["web"] != nil {
		t.Error("discover --add saved a guest all the same")
	}
	// Run again, it adds the guest and keeps the node.
	if out := wg(t, dir, "discover", "pve1", "--add"); !strings.Contains(out, "Added web.") {
		t.Errorf("discover --add again:\n%s", out)
	}
	if inv := load(t, dir); inv.Nodes["late"] == nil || inv.Nodes["web"] == nil {
		t.Errorf("after the second discover: %v", inv.NodeNames())
	}

	// And with the lock held by another command when it comes to save.
	pve.WriteStub("pvesh_cluster_resources", `[{"type":"lxc","vmid":101,"name":"web","node":"pve1","status":"running"},
		{"type":"lxc","vmid":102,"name":"db","node":"pve1","status":"running"}]`)
	pve.WriteStub("pvesh_nodes_pve1_lxc_102_interfaces", `[{"name":"eth0","inet":"192.168.1.102/24"}]`)
	unlock, err := state.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	wgErr(t, dir, "another wglink is changing "+dir, "discover", "pve1", "--add")
	unlock()
	if load(t, dir).Nodes["db"] != nil {
		t.Error("discover --add saved without the lock")
	}
}

// export makes a device's key pair, plans, which reads the nodes, and then
// records the export and saves the new public key in wglink.yaml. If
// wglink.yaml changed while it read the nodes, it records and saves
// nothing: before, it wrote its older copy of the file over the change.
func TestExportAfterTheInventoryChanged(t *testing.T) {
	dir, fakes := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	wg(t, dir, "apply", "--yes")
	wg(t, dir, "node", "add", "phone", "--manual")
	wg(t, dir, "net", "join", "lab", "phone")
	stateBefore := readFile(t, filepath.Join(dir, state.FileName))

	// Held in the probe of pve1, at the first thing it pipes through awk.
	hold := fakes["pve1"].HoldTool("awk")
	file := filepath.Join(t.TempDir(), "phone.conf")
	e := start(t, "--dir", dir, "export", "lab", "phone", "-o", file)
	hold.Reached()
	wg(t, dir, "node", "add", "late", "--ssh", "root@192.168.1.99", "--no-check")
	hold.Release()
	err := e.wait()
	if err == nil || !strings.Contains(err.Error(), config.FileName+" changed since this command read it") {
		t.Errorf("export after an edit: err = %v\n%s", err, e.output())
	}
	inv := load(t, dir)
	if inv.Nodes["late"] == nil {
		t.Error("export saved its older copy of wglink.yaml over the node added meanwhile")
	}
	if key := inv.Nodes["phone"].Manual.PubKey; key != "" {
		t.Errorf("export saved a public key (%s) for a config it didn't deliver", key)
	}
	if got := readFile(t, filepath.Join(dir, state.FileName)); got != stateBefore {
		t.Errorf("a refused export changed the state file:\n%s", got)
	}
	if _, err := os.Stat(file); err == nil {
		t.Errorf("a refused export wrote %s", file)
	}

	// Run again, it works, and the key in wglink.yaml is the config's.
	wg(t, dir, "export", "lab", "phone", "-o", file)
	if inv := load(t, dir); inv.Nodes["phone"].Manual.PubKey == "" || inv.Nodes["late"] == nil {
		t.Errorf("after the second export: %+v", inv.Nodes["phone"].Manual)
	}
}
