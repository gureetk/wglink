package cli

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/config"
)

// wg runs wglink against dir and fails the test on error.
func wg(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := runCLI(append([]string{"--dir", dir}, args...)...)
	if err != nil {
		t.Fatalf("wglink %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// wgErr runs wglink against dir and expects an error containing want.
func wgErr(t *testing.T, dir, want string, args ...string) {
	t.Helper()
	_, err := runCLI(append([]string{"--dir", dir}, args...)...)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("wglink %s: err = %v, want %q", strings.Join(args, " "), err, want)
	}
}

func load(t *testing.T, dir string) *config.Inventory {
	t.Helper()
	inv, err := config.Load(filepath.Join(dir, config.FileName))
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

// newInventory makes a directory with wglink.yaml and a few nodes.
func newInventory(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	wg(t, dir, "init")
	wg(t, dir, "node", "add", "pve1", "--ssh", "root@192.168.1.10", "--no-check")
	wg(t, dir, "node", "add", "nas", "--ssh", "admin@nas.lan", "--sudo", "--endpoint", "192.168.1.20", "--no-check")
	wg(t, dir, "node", "add", "ct101", "--pct", "101", "--via", "pve1", "--endpoint", "192.168.1.101", "--no-check")
	return dir
}

func TestInit(t *testing.T) {
	dir := t.TempDir()
	out := wg(t, dir, "init", "--pool", "10.50.0.0/16")
	if !strings.Contains(out, "Created") {
		t.Errorf("output: %s", out)
	}
	inv := load(t, dir)
	if inv.Defaults.Pool.String() != "10.50.0.0/16" {
		t.Errorf("pool = %s", inv.Defaults.Pool)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, ".gitignore")); !strings.Contains(string(b), ".wglink.state.json.lock") {
		t.Errorf(".gitignore = %q", b)
	}
	wgErr(t, dir, "already exists", "init")
	wgErr(t, t.TempDir(), "--pool", "init", "--pool", "nonsense")
}

// init's .gitignore keeps out of git what the inventory's directory also
// holds and that isn't the inventory: the lock, the state file's backups,
// and exported configs, which hold a device's private key (the README has
// the user write `export -o phone.conf` there). It leaves the inventory and
// the state file themselves to git.
func TestInitGitignore(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	dir := t.TempDir()
	wg(t, dir, "init")
	home := t.TempDir() // no user-level ignore file of the machine's
	git := func(args ...string) error {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME="+home, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		return cmd.Run()
	}
	if err := git("init", "-q"); err != nil {
		t.Skipf("git init: %v", err)
	}
	// ignored: git check-ignore exits 0 for an ignored path and 1 for one
	// that isn't; anything else is git failing.
	ignored := func(name string) bool {
		err := git("check-ignore", "-q", "--no-index", name)
		var ee *exec.ExitError
		if err != nil && !(errors.As(err, &ee) && ee.ExitCode() == 1) {
			t.Fatalf("git check-ignore %s: %v", name, err)
		}
		return err == nil
	}
	for _, name := range []string{
		"phone.conf", "wg-lab.conf", "sub/laptop.conf", // exports
		"wglink.state.json.20261205T143012Z.bak", "wglink.state.json.20261205T143012Z.2.bak", "wglink.state.json.bak", // rebuild's backups
		".wglink.state.json.lock",
	} {
		if !ignored(name) {
			t.Errorf("git doesn't ignore %s", name)
		}
	}
	for _, name := range []string{"wglink.yaml", "wglink.state.json", "README.md", "phone.conf.txt", "wglink.state.json.20261205T143012Z.json"} {
		if ignored(name) {
			t.Errorf("git ignores %s", name)
		}
	}

	// A .gitignore that is there already is the user's, and stays as it is.
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, ".gitignore"), []byte("mine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wg(t, other, "init")
	if b, _ := os.ReadFile(filepath.Join(other, ".gitignore")); string(b) != "mine\n" {
		t.Errorf("init changed an existing .gitignore: %q", b)
	}
}

func TestNodeCommands(t *testing.T) {
	dir := newInventory(t)
	wg(t, dir, "node", "add", "web", "--exec", "docker exec -i web", "--endpoint", "none", "--no-check")
	wg(t, dir, "node", "add", "laptop", "--local", "--endpoint", "192.168.1.50", "--keepalive", "25", "--service", "none", "--no-check")
	wg(t, dir, "node", "add", "vm200", "--qm", "200", "--via", "pve1", "--endpoint", "192.168.1.200", "--no-check")
	inv := load(t, dir)
	if n := inv.Nodes["nas"]; n.SSH != "admin@nas.lan" || !n.Sudo || n.Endpoint.Host != "192.168.1.20" {
		t.Errorf("nas = %+v", n)
	}
	if n := inv.Nodes["ct101"]; n.PCT == nil || n.PCT.Via != "pve1" || n.PCT.VMID != 101 {
		t.Errorf("ct101 = %+v", n)
	}
	if n := inv.Nodes["vm200"]; n.QM == nil || n.QM.Via != "pve1" || n.QM.VMID != 200 {
		t.Errorf("vm200 = %+v", n)
	}
	if n := inv.Nodes["web"]; strings.Join(n.Exec, " ") != "docker exec -i web" || !n.Endpoint.None {
		t.Errorf("web = %+v", n)
	}
	if n := inv.Nodes["laptop"]; !n.Local || n.Keepalive != 25 || n.Service != "none" {
		t.Errorf("laptop = %+v", n)
	}

	list := wg(t, dir, "node", "list")
	for _, want := range []string{"NAME", "ct101    pct 101 via pve1", "vm200    qm 200 via pve1", "ssh admin@nas.lan (sudo)", "exec docker exec -i web", "ssh host"} {
		if !strings.Contains(list, want) {
			t.Errorf("node list lacks %q:\n%s", want, list)
		}
	}

	wgErr(t, dir, "already exists", "node", "add", "nas", "--local", "--no-check")
	wgErr(t, dir, "use lowercase", "node", "add", "Bad_Name", "--local", "--no-check")
	wgErr(t, dir, "say how to reach it", "node", "add", "x", "--no-check")
	wgErr(t, dir, "--pct needs --via", "node", "add", "x", "--pct", "102", "--no-check")
	wgErr(t, dir, "--qm needs --via", "node", "add", "x", "--qm", "102", "--no-check")
	wgErr(t, dir, "--via goes with --pct or --qm", "node", "add", "x", "--ssh", "x", "--via", "pve1", "--no-check")
	wgErr(t, dir, "none of the others can be", "node", "add", "x", "--ssh", "a", "--local", "--no-check")
	wgErr(t, dir, "must not start with -", "node", "add", "x", "--ssh", "-oProxyCommand=evil", "--no-check")
	if _, ok := load(t, dir).Nodes["x"]; ok {
		t.Error("an invalid node reached wglink.yaml")
	}

	wgErr(t, dir, "is reached through pve1", "node", "rm", "pve1")
	wg(t, dir, "node", "rm", "ct101")
	wgErr(t, dir, "vm200 is reached through pve1", "node", "rm", "pve1")
	wg(t, dir, "connect", "nas", "laptop")
	wgErr(t, dir, "use --force", "node", "rm", "nas")
	wg(t, dir, "node", "rm", "nas", "--force")
	inv = load(t, dir)
	if _, ok := inv.Nodes["nas"]; ok {
		t.Error("nas still present")
	}
	if m := inv.Networks["nas-laptop"].Members; len(m) != 1 || m[0].Name != "laptop" {
		t.Errorf("members = %+v", m)
	}
	wgErr(t, dir, "no node named", "node", "rm", "ghost")
}

func TestConnect(t *testing.T) {
	dir := newInventory(t)
	out := wg(t, dir, "connect", "pve1", "nas")
	if !strings.Contains(out, "Network pve1-nas: pve1, nas.") {
		t.Errorf("output: %s", out)
	}
	wg(t, dir, "connect", "pve1", "nas", "ct101")
	wg(t, dir, "connect", "nas", "pve1", "--name", "backup", "--subnet", "172.30.5.0/24", "--port", "51900", "--ip", "nas=.10")
	inv := load(t, dir)
	if _, ok := inv.Networks["net1"]; !ok {
		t.Errorf("three nodes should make net1: %v", inv.NetworkNames())
	}
	b := inv.Networks["backup"]
	if b.Subnet.String() != "172.30.5.0/24" || b.Port != 51900 {
		t.Errorf("backup = %+v", b)
	}
	if m, _ := b.Member("nas"); m.Addr.String() != ".10" {
		t.Errorf("nas = %+v", m)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, config.FileName))
	if !strings.Contains(string(raw), `nas: ".10"`) {
		t.Errorf("pin should be quoted:\n%s", raw)
	}
	// Connecting more nodes to an existing network adds them.
	wg(t, dir, "connect", "ct101", "pve1", "--name", "backup")
	if n := len(load(t, dir).Networks["backup"].Members); n != 3 {
		t.Errorf("backup has %d members", n)
	}
	wgErr(t, dir, "no node named ghost", "connect", "pve1", "ghost")
	wgErr(t, dir, "isn't one of the nodes", "connect", "pve1", "nas", "--ip", "ct101=.5")
	wgErr(t, dir, "want NODE=ADDRESS", "connect", "pve1", "nas", "--name", "x", "--ip", "nas")
	wgErr(t, dir, "requires at least 2", "connect", "pve1")
}

func TestNetCommands(t *testing.T) {
	dir := newInventory(t)
	wg(t, dir, "net", "create", "lab", "--mtu", "1380")
	wg(t, dir, "net", "join", "lab", "pve1", "nas")
	wg(t, dir, "net", "join", "lab", "ct101", "--ip", ".50")
	inv := load(t, dir)
	lab := inv.Networks["lab"]
	if lab.MTU != 1380 || len(lab.Members) != 3 {
		t.Errorf("lab = %+v", lab)
	}
	if m, _ := lab.Member("ct101"); m.Addr.String() != ".50" {
		t.Errorf("ct101 = %+v", m)
	}

	wgErr(t, dir, "needs a fixed subnet", "ip", "lab", "nas", "10.99.9.9")
	wg(t, dir, "net", "set", "lab", "--subnet", "10.99.9.0/24")
	wg(t, dir, "ip", "lab", "nas", "10.99.9.9")
	if m, _ := load(t, dir).Networks["lab"].Member("nas"); m.Addr.String() != "10.99.9.9" {
		t.Errorf("nas = %+v", m)
	}
	wg(t, dir, "ip", "lab", "nas", "auto")
	wgErr(t, dir, "isn't in lab", "ip", "lab", "laptop", ".5")

	wg(t, dir, "net", "set", "lab", "--subnet", "auto", "--mtu", "auto", "--port", "51830", "--iface", "wglab")
	lab = load(t, dir).Networks["lab"]
	if !lab.Subnet.Auto() || lab.MTU != 0 || lab.Port != 51830 || lab.IfaceName() != "wglab" {
		t.Errorf("lab = %+v", lab)
	}
	wgErr(t, dir, "nothing to change", "net", "set", "lab")
	wgErr(t, dir, "--mtu", "net", "set", "lab", "--mtu", "99")

	list := wg(t, dir, "net", "list")
	if !strings.Contains(list, "lab    wglab   auto     51830") {
		t.Errorf("net list:\n%s", list)
	}
	show := wg(t, dir, "net", "show", "lab")
	for _, want := range []string{"interface  wglab", "subnet     auto (picked at the next apply)", "port       51830 (pinned)", "ct101    -         pinned .50"} {
		if !strings.Contains(show, want) {
			t.Errorf("net show lacks %q:\n%s", want, show)
		}
	}

	wg(t, dir, "net", "leave", "lab", "nas")
	wgErr(t, dir, "isn't in lab", "net", "leave", "lab", "nas")
	wg(t, dir, "net", "rm", "lab")
	if len(load(t, dir).Networks) != 0 {
		t.Error("lab still present")
	}
	wgErr(t, dir, "no network named", "net", "rm", "lab")
	wgErr(t, dir, "at most 12", "net", "create", "averyverylongname")
}

func TestNoInventory(t *testing.T) {
	wgErr(t, t.TempDir(), "run \"wglink init\"", "node", "list")
}

func TestEmptyLists(t *testing.T) {
	dir := t.TempDir()
	wg(t, dir, "init")
	if out := wg(t, dir, "node", "list"); !strings.Contains(out, "No nodes yet") {
		t.Errorf("node list: %s", out)
	}
	if out := wg(t, dir, "net", "list"); !strings.Contains(out, "No networks yet") {
		t.Errorf("net list: %s", out)
	}
}

func TestHubFlags(t *testing.T) {
	dir := newInventory(t)
	wg(t, dir, "connect", "pve1", "nas", "ct101", "--name", "lab", "--hub", "pve1")
	if n := load(t, dir).Networks["lab"]; n.Hub != "pve1" {
		t.Errorf("hub = %q", n.Hub)
	}
	if out := wg(t, dir, "net", "show", "lab"); !strings.Contains(out, "hub        pve1 (the others connect through it)") {
		t.Errorf("net show:\n%s", out)
	}
	if out := wg(t, dir, "net", "list"); !strings.Contains(out, "pve1 (hub),nas,ct101") {
		t.Errorf("net list:\n%s", out)
	}
	wgErr(t, dir, "hub: ghost isn't a member", "net", "set", "lab", "--hub", "ghost")
	wg(t, dir, "net", "set", "lab", "--hub", "none")
	if n := load(t, dir).Networks["lab"]; n.Hub != "" {
		t.Errorf("hub after --hub none = %q", n.Hub)
	}
	if out := wg(t, dir, "net", "show", "lab"); !strings.Contains(out, "topology   full mesh") {
		t.Errorf("net show:\n%s", out)
	}
}

func TestRoutesCommand(t *testing.T) {
	dir := newInventory(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	if out := wg(t, dir, "routes", "lab", "nas", "192.168.50.0/24", "192.168.60.0/24"); !strings.Contains(out, "nas routes 192.168.50.0/24, 192.168.60.0/24 in lab.") {
		t.Errorf("output: %s", out)
	}
	if m, _ := load(t, dir).Networks["lab"].Member("nas"); len(m.Routes) != 2 {
		t.Errorf("nas = %+v", m)
	}
	if out := wg(t, dir, "net", "show", "lab"); !strings.Contains(out, "192.168.50.0/24,192.168.60.0/24") {
		t.Errorf("net show:\n%s", out)
	}
	wgErr(t, dir, "write 192.168.50.1/24 as 192.168.50.0/24", "routes", "lab", "nas", "192.168.50.1/24")
	wgErr(t, dir, "isn't a subnet", "routes", "lab", "nas", "lan")
	wgErr(t, dir, "ct101 isn't in lab", "routes", "lab", "ct101", "10.1.0.0/16")
	wg(t, dir, "routes", "lab", "nas")
	if m, _ := load(t, dir).Networks["lab"].Member("nas"); len(m.Routes) != 0 {
		t.Errorf("routes not cleared: %+v", m)
	}
}

func TestPSKFlags(t *testing.T) {
	dir := newInventory(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab", "--psk")
	if !load(t, dir).Networks["lab"].PSK {
		t.Error("connect --psk didn't turn preshared keys on")
	}
	if out := wg(t, dir, "net", "show", "lab"); !strings.Contains(out, "psk        on (each pair of peers shares one)") {
		t.Errorf("net show:\n%s", out)
	}
	wg(t, dir, "net", "set", "lab", "--psk=false")
	if load(t, dir).Networks["lab"].PSK {
		t.Error("--psk=false left preshared keys on")
	}
	wg(t, dir, "net", "create", "backup", "--psk")
	if !load(t, dir).Networks["backup"].PSK {
		t.Error("net create --psk didn't turn preshared keys on")
	}
}

func TestIPv6Flags(t *testing.T) {
	dir := newInventory(t)
	wg(t, dir, "connect", "pve1", "nas", "--ipv6", "--name", "lab")
	if v := load(t, dir).Networks["lab"].IPv6; !v.On || v.Subnet.IsValid() {
		t.Errorf("connect --ipv6: %+v", v)
	}
	if out := wg(t, dir, "net", "show", "lab"); !strings.Contains(out, "ipv6       auto (picked at the next apply)") {
		t.Errorf("net show:\n%s", out)
	}
	wg(t, dir, "net", "set", "lab", "--ipv6=fd12:3456:789a::/64")
	if out := wg(t, dir, "net", "show", "lab"); !strings.Contains(out, "ipv6       fd12:3456:789a::/64 (pinned)") {
		t.Errorf("net show:\n%s", out)
	}
	wgErr(t, dir, "--ipv6: ipv6 10.0.0.0/24: must be an IPv6 subnet", "net", "set", "lab", "--ipv6=10.0.0.0/24")
	wg(t, dir, "net", "set", "lab", "--ipv6=off")
	if v := load(t, dir).Networks["lab"].IPv6; v.On {
		t.Errorf("--ipv6=off: %+v", v)
	}
}

func TestJoiningAgainKeepsPins(t *testing.T) {
	dir := newInventory(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab", "--ip", "nas=.10")
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	wg(t, dir, "net", "join", "lab", "nas")
	if m, _ := load(t, dir).Networks["lab"].Member("nas"); m.Addr.String() != ".10" {
		t.Errorf("nas = %s, want its pinned .10", m.Addr)
	}
}
