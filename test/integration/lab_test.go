//go:build integration

package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// The lab's LAN is TEST-NET-2, which real networks never route. Nodes live
// in network namespaces bridged together inside one more namespace, so the
// host's firewall never sees their traffic. The host reaches the LAN at .254.
const (
	lanNS   = "wgl-lan"
	lanNet  = "198.51.100."
	lanHost = lanNet + "254"
)

// lab is a LAN of throwaway nodes and an inventory that describes them.
type lab struct {
	t     *testing.T
	dir   string // holds wglink.yaml and wglink.state.json
	work  string // node files, wrappers and ssh keys
	env   *[]string
	nodes map[string]*machine
	seen  *bytes.Buffer // everything wglink printed, to check for leaked keys
	// keys holds every private and preshared key that has been on a node,
	// with where it was first seen, for the leak check.
	keys map[string]string
}

// machine is one node in the lab.
type machine struct {
	name  string
	lan   string   // its LAN address
	run   []string // runs a command as root on it
	wgDir string   // its /etc/wireguard, as the host sees it
	iface string   // if set, the only interface of the lab's in wgDir
}

func newLab(t *testing.T) *lab {
	l := &lab{t: t, dir: t.TempDir(), work: t.TempDir(), env: &[]string{}, nodes: map[string]*machine{}, seen: &bytes.Buffer{}, keys: map[string]string{}}
	// At the end of every test, after all its subtests: no key that was on
	// a node may appear in anything wglink printed or wrote beside the
	// inventory.
	t.Cleanup(l.checkLeaks)
	// ssh's shared connections live in a directory of the lab's own, so no
	// test reuses one another test left open, and end with the test.
	*l.env = append(*l.env, "XDG_RUNTIME_DIR="+l.work)
	t.Cleanup(func() { exec.Command("pkill", "-f", "^ssh: "+l.work+"/wglink-ssh/").Run() })
	l.removeNetns(lanNS)
	l.root("ip", "netns", "add", lanNS)
	t.Cleanup(func() { l.removeNetns(lanNS) })
	l.root("ip", "-n", lanNS, "link", "add", "br0", "type", "bridge")
	l.root("ip", "-n", lanNS, "link", "set", "dev", "br0", "up")
	l.tryRoot("ip", "link", "del", "wgl-host")
	l.root("ip", "link", "add", "wgl-host", "type", "veth", "peer", "name", "host", "netns", lanNS)
	l.root("ip", "-n", lanNS, "link", "set", "dev", "host", "master", "br0", "up")
	l.root("ip", "addr", "add", lanHost+"/24", "dev", "wgl-host")
	l.root("ip", "link", "set", "dev", "wgl-host", "up")
	l.wglink("init")
	return l
}

// in returns the lab reporting to a subtest.
func (l *lab) in(t *testing.T) *lab {
	c := *l
	c.t = t
	return &c
}

// sudo is the prefix that runs a host command as root.
func sudo() []string {
	if os.Geteuid() == 0 {
		return nil
	}
	return []string{"sudo", "-n"}
}

// root runs a command as root on the host and fails the test if it fails.
func (l *lab) root(argv ...string) string {
	l.t.Helper()
	out, err := l.tryRoot(argv...)
	if err != nil {
		l.t.Fatalf("%s: %v\n%s", strings.Join(argv, " "), err, out)
	}
	return out
}

func (l *lab) tryRoot(argv ...string) (string, error) {
	argv = append(sudo(), argv...)
	out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
	return string(out), err
}

// removeNetns kills whatever runs in a namespace, then deletes it.
func (l *lab) removeNetns(ns string) {
	if pids, err := l.tryRoot("ip", "netns", "pids", ns); err == nil {
		for _, pid := range strings.Fields(pids) {
			l.tryRoot("kill", "-9", pid)
		}
	}
	l.tryRoot("ip", "netns", "del", ns)
}

// netnsNode adds a node in its own network namespace at lanNet.N, with a
// private /etc/wireguard, reached through an exec wrapper. Without the
// WireGuard kernel module it gets a private /run/wireguard too, where
// wireguard-go keeps its sockets. With the module it gets none: where that
// directory exists, Ubuntu 26.04's AppArmor profile for wg stops it from
// listing interfaces, and making it in a node makes it on the host too,
// which shares /run.
func (l *lab) netnsNode(name string, n int) *machine {
	l.t.Helper()
	ns := "wgl-" + name
	l.removeNetns(ns)
	l.root("ip", "netns", "add", ns)
	l.t.Cleanup(func() { l.removeNetns(ns) })
	l.root("ip", "link", "add", "eth0", "netns", ns, "type", "veth", "peer", "name", name, "netns", lanNS)
	l.root("ip", "-n", lanNS, "link", "set", "dev", name, "master", "br0", "up")
	lan := fmt.Sprintf("%s%d", lanNet, n)
	l.root("ip", "-n", ns, "addr", "add", lan+"/24", "dev", "eth0")
	l.root("ip", "-n", ns, "link", "set", "dev", "eth0", "up")
	l.root("ip", "-n", ns, "link", "set", "dev", "lo", "up")
	// A fresh machine forwards nothing. New namespaces copy the host's IPv4
	// settings, and CI runners forward (Docker turns it on), so a hub
	// would forward even if wglink didn't turn that on.
	l.root("ip", "netns", "exec", ns, "sysctl", "-q", "-w", "net.ipv4.conf.all.forwarding=0", "net.ipv4.conf.default.forwarding=0")

	home := filepath.Join(l.work, name)
	dirs := []string{"etc"}
	if !kernelWireGuard() {
		dirs = append(dirs, "run")
	}
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			l.t.Fatal(err)
		}
	}
	wrapper := filepath.Join(home, "node.sh")
	script := fmt.Sprintf(`#!/bin/sh
# Runs a command as root on node %s. LOG_LEVEL goes along, as it does to a
# node wglink reaches through a command of its own; sudo would drop it.
exec %s ip netns exec %s env ${LOG_LEVEL:+"LOG_LEVEL=$LOG_LEVEL"} sh -c '
mkdir -p /etc/wireguard /run/sshd
mount --bind "$0/etc" /etc/wireguard
if [ -d "$0/run" ]; then mkdir -p /run/wireguard && mount --bind "$0/run" /run/wireguard; fi
exec "$@"' %s "$@"
`, name, strings.Join(sudo(), " "), ns, home)
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		l.t.Fatal(err)
	}
	nd := &machine{name: name, lan: lan, run: []string{wrapper}, wgDir: filepath.Join(home, "etc")}
	l.nodes[name] = nd
	return nd
}

// kernelWireGuard reports whether this machine has the WireGuard kernel
// module loaded; without it, wg-quick uses wireguard-go.
func kernelWireGuard() bool {
	_, err := os.Stat("/sys/module/wireguard")
	return err == nil
}

// hostForwardingOff makes interfaces created on this machine start with
// IPv4 forwarding off until the test ends, so a hub here forwards only if
// wglink turned that on. CI runners forward on every interface.
func hostForwardingOff(t *testing.T) {
	t.Helper()
	const file = "/proc/sys/net/ipv4/conf/default/forwarding"
	was, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	set := func(v string) error {
		argv := append(sudo(), "sh", "-c", "echo "+v+" > "+file)
		return exec.Command(argv[0], argv[1:]...).Run()
	}
	if err := set("0"); err != nil {
		t.Fatalf("turning forwarding off for new interfaces: %v", err)
	}
	t.Cleanup(func() { set(strings.TrimSpace(string(was))) })
}

// dropIn is wglink's drop-in for wg-quick@iface on this machine.
func dropIn(iface string) string {
	return "/etc/systemd/system/wg-quick@" + iface + ".service.d/wglink-forwarding.conf"
}

// removeDropIn removes wglink's drop-in for wg-quick@iface on this machine
// and its directory if that is left empty.
func removeDropIn(iface string) []string {
	return []string{"sh", "-c", `rm -f "$1" && rmdir "${1%/*}" 2>/dev/null; [ ! -d /run/systemd/system ] || systemctl daemon-reload`, "sh", dropIn(iface)}
}

// addExecNode adds a namespace node to the inventory, reached through its wrapper.
func (l *lab) addExecNode(name string, n int) {
	nd := l.netnsNode(name, n)
	l.wglink("node", "add", name, "--exec", nd.run[0], "--endpoint", nd.lan, "--service", "none")
}

// addSSHNode adds a namespace node running its own sshd, reached over SSH as
// root. Its endpoint comes from the SSH destination.
func (l *lab) addSSHNode(name string, n int) *sshServer {
	l.t.Helper()
	nd := l.netnsNode(name, n)
	sshd := l.startSSHD(name, nd.run, nd.lan, 22)
	l.t.Cleanup(func() {
		l.removeNetns("wgl-" + name)
		if !sshd.wait() {
			l.t.Errorf("sshd on %s didn't stop", name)
		}
	})
	l.wglink("node", "add", name, "--ssh", "root@"+nd.lan, "--service", "none")
	return sshd
}

// sshServer is an sshd the lab started for one node.
type sshServer struct {
	run     []string // the prefix that starts it as root where the node is
	config  string
	pidFile string
	logFile string // a file, not a pipe: sessions outlive the listener
	addr    string
	done    chan struct{}
}

// sshClient makes the key and ssh config wglink logs in with, once per lab.
func (l *lab) sshClient() (id string) {
	l.t.Helper()
	id = filepath.Join(l.work, "id_ed25519")
	if _, err := os.Stat(id); err == nil {
		return id
	}
	l.run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "wglink-test", "-f", id)
	pub, err := os.ReadFile(id + ".pub")
	if err != nil {
		l.t.Fatal(err)
	}
	l.writeFile(filepath.Join(l.work, "authorized_keys"), string(pub))
	cfg := filepath.Join(l.work, "ssh_config")
	l.writeFile(cfg, fmt.Sprintf(`Host *
    User root
    IdentityFile %s
    IdentitiesOnly yes
    UserKnownHostsFile %s/known_hosts
    StrictHostKeyChecking accept-new
`, id, l.work))
	*l.env = append(*l.env, "WGLINK_SSH_CONFIG="+cfg)
	return id
}

func (l *lab) writeFile(path, text string) {
	l.t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		l.t.Fatal(err)
	}
}

// rootWrite writes a file as root, mode 0600, as wglink's files are. The
// text may hold a key, so it goes through a file of the lab's own and never
// onto a command line, which root's failure message would print.
func (l *lab) rootWrite(path, text string) {
	l.t.Helper()
	f, err := os.CreateTemp(l.work, "root-write-")
	if err != nil {
		l.t.Fatal(err)
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(text); err != nil {
		l.t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		l.t.Fatal(err)
	}
	l.root("install", "-m", "600", f.Name(), path)
}

// startSSHD starts an sshd for node name on addr:port, as root through run,
// that lets the lab's key in as root, and waits until it accepts connections.
// Lines in extra go into its sshd_config as well.
func (l *lab) startSSHD(name string, run []string, addr string, port int, extra ...string) *sshServer {
	l.t.Helper()
	l.sshClient()
	home := filepath.Join(l.work, name)
	if err := os.MkdirAll(home, 0o755); err != nil {
		l.t.Fatal(err)
	}
	l.run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", filepath.Join(home, "host_key"))
	s := &sshServer{run: run, config: filepath.Join(home, "sshd_config"), pidFile: filepath.Join(home, "sshd.pid"), logFile: filepath.Join(home, "sshd.log"), addr: net.JoinHostPort(addr, fmt.Sprint(port))}
	l.writeFile(s.config, fmt.Sprintf(`ListenAddress %s
HostKey %s/host_key
PidFile %s
AuthorizedKeysFile %s/authorized_keys
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
%s`, s.addr, home, s.pidFile, l.work, strings.Join(append(extra, ""), "\n")))
	s.start(l)
	return s
}

// start starts sshd and waits until it accepts connections.
func (s *sshServer) start(l *lab) {
	l.t.Helper()
	argv := append(slices.Clone(s.run), "/usr/sbin/sshd", "-D", "-e", "-f", s.config)
	cmd := exec.Command(argv[0], argv[1:]...)
	log, err := os.OpenFile(s.logFile, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		l.t.Fatal(err)
	}
	defer log.Close()
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	s.done = make(chan struct{})
	go func() {
		cmd.Wait()
		close(s.done)
	}()
	for start := time.Now(); ; time.Sleep(100 * time.Millisecond) {
		if c, err := net.DialTimeout("tcp", s.addr, time.Second); err == nil {
			c.Close()
			return
		}
		if time.Since(start) > 10*time.Second {
			l.t.Fatalf("sshd on %s didn't start:\n%s", s.addr, s.log())
		}
	}
}

// stopListening stops the sshd that accepts new connections. Connections
// it already handed off, such as ssh's shared master, keep working.
func (s *sshServer) stopListening(l *lab) {
	l.t.Helper()
	pid := strings.TrimSpace(l.root("cat", s.pidFile))
	l.root("kill", pid)
	if !s.wait() {
		l.t.Fatalf("sshd on %s didn't stop", s.addr)
	}
	if c, err := net.DialTimeout("tcp", s.addr, time.Second); err == nil {
		c.Close()
		l.t.Fatalf("sshd on %s still accepts connections", s.addr)
	}
}

// wait waits a while for the sshd process to end, and reports whether it did.
func (s *sshServer) wait() bool {
	select {
	case <-s.done:
		return true
	case <-time.After(10 * time.Second):
		return false
	}
}

// log returns what sshd has logged.
func (s *sshServer) log() string {
	b, _ := os.ReadFile(s.logFile)
	return string(b)
}

// logins counts the SSH connections sshd has accepted.
func (s *sshServer) logins() int { return strings.Count(s.log(), "Accepted publickey for root") }

// addHostNode adds the machine running the tests as a local node that uses
// systemd, when WGLINK_INTEGRATION_HOST=1 allows it.
func (l *lab) addHostNode(name, iface string) bool {
	if os.Getenv("WGLINK_INTEGRATION_HOST") != "1" {
		return false
	}
	l.hostMachine(name, iface)
	l.wglink("node", "add", name, "--local", "--sudo", "--endpoint", lanHost, "--service", "systemd")
	return true
}

// addSSHHostNode adds the machine running the tests, with its real systemd,
// as a node reached over SSH: an sshd on the lab's LAN address of the host,
// port 2222, lets wglink in as root. So apply arms the undo timer there and
// confirms each change over a new connection, as with any SSH node. Only
// with WGLINK_INTEGRATION_HOST=1.
func (l *lab) addSSHHostNode(name, iface string) (*sshServer, bool) {
	l.t.Helper()
	if os.Getenv("WGLINK_INTEGRATION_HOST") != "1" {
		return nil, false
	}
	return l.sshHostNode(name, iface, "systemd"), true
}

// sshHostNode adds this machine as a node reached over SSH, with the given
// service setting. Lines in extra go into its sshd_config.
func (l *lab) sshHostNode(name, iface, service string, extra ...string) *sshServer {
	l.t.Helper()
	l.hostMachine(name, iface)
	l.root("mkdir", "-p", "/run/sshd")
	sshd := l.startSSHD(name, sudo(), lanHost, 2222, extra...)
	l.t.Cleanup(func() {
		if out, err := l.tryRoot("cat", sshd.pidFile); err == nil {
			l.tryRoot("kill", strings.TrimSpace(out))
			sshd.wait()
		}
	})
	l.wglink("node", "add", name, "--ssh", "ssh://root@"+lanHost+":2222", "--service", service)
	return sshd
}

// hostMachine adds this machine as a lab node with one interface, and puts
// its systemd units and files for that interface back as they were after
// the test.
func (l *lab) hostMachine(name, iface string) {
	l.t.Helper()
	nd := &machine{name: name, lan: lanHost, run: sudo(), wgDir: "/etc/wireguard", iface: iface}
	l.nodes[name] = nd
	cleanup := func() {
		l.tryRoot("systemctl", "stop", "wglink-revert-"+iface+".timer")
		l.tryRoot("systemctl", "disable", "--now", "wg-quick@"+iface)
		l.tryRoot("ip", "link", "del", iface)
		l.tryRoot("sh", "-c", "rm -f /etc/wireguard/"+iface+".* /etc/wireguard/."+iface+".*")
		l.tryRoot(removeDropIn(iface)...)
	}
	cleanup()
	l.t.Cleanup(cleanup)
}

// run runs a host command as the test user.
func (l *lab) run(argv ...string) string {
	l.t.Helper()
	out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
	if err != nil {
		l.t.Fatalf("%s: %v\n%s", strings.Join(argv, " "), err, out)
	}
	return string(out)
}

// wglink runs wglink on the lab's inventory and fails the test if it fails.
func (l *lab) wglink(args ...string) string {
	l.t.Helper()
	out, err := l.tryWglink(args...)
	if err != nil {
		l.t.Fatalf("wglink %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func (l *lab) tryWglink(args ...string) (string, error) {
	l.collectKeys()
	cmd := exec.Command(bin, append([]string{"--dir", l.dir}, args...)...)
	cmd.Env = append(os.Environ(), *l.env...)
	out, err := cmd.CombinedOutput()
	l.seen.Write(out)
	l.collectKeys()
	return string(out), err
}

// on runs a command as root on a node.
func (l *lab) on(name string, argv ...string) (string, error) {
	isWglink := argv[0] == bin
	argv = append(append([]string{}, l.nodes[name].run...), argv...)
	out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
	if isWglink {
		l.seen.Write(out)
		l.collectKeys()
	}
	return string(out), err
}

// keyLine finds keys in configs: wglink's own, hand-written or exported.
var keyLine = regexp.MustCompile(`(?im)^[ \t]*(?:PrivateKey|PresharedKey)[ \t]*=[ \t]*([A-Za-z0-9+/]{43}=)`)

// keyish is anything shaped like a WireGuard key.
var keyish = regexp.MustCompile(`[A-Za-z0-9+/]{43}=`)

// hideKeys is s with everything shaped like a key hidden, public keys too:
// for a failure message that shows what wg printed or a config holds. CI
// logs are public, and the lab's keys stay out of them like any other.
func hideKeys(s string) string { return keyish.ReplaceAllString(s, "(a key)") }

// output runs a command and returns what it printed on standard output. Its
// error holds what the command printed on standard error, never what it
// printed on standard output: for commands that print keys.
func output(argv ...string) (string, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if msg := strings.TrimSpace(stderr.String()); err != nil && msg != "" {
		err = fmt.Errorf("%w: %s", err, msg)
	}
	return string(out), err
}

// readFiles is the script collectKeys runs on a node, as root: it prints
// each regular file in the directory $1 after a line "==> NAME". A file
// that a node script deletes between the listing and the read is no error:
// it is left out. For a file it can't read for any other reason it prints
// cat's error, which names the file, on standard error, reads on, and
// fails at the end.
const readFiles = `st=0
for f in "$1"/* "$1"/.*; do
	[ -f "$f" ] || continue
	printf '\n==> %s\n' "${f##*/}"
	{ err=$(cat -- "$f" 2>&1 >&3); } 3>&1 && continue
	[ -e "$f" ] || continue
	printf '%s\n' "$err" >&2
	st=1
done
exit $st`

// nodeKeys returns every private and preshared key in the files of a
// node's WireGuard directory, in key files and in configs and their
// copies, each with the first file it is in; with iface set, in that
// interface's files only. prefix runs the reading as root. Its error names
// the files it couldn't read and holds nothing it read; the keys of the
// files it could read come with it.
func nodeKeys(prefix []string, dir, iface string) (map[string]string, error) {
	out, err := output(append(slices.Clone(prefix), "sh", "-c", readFiles, "sh", dir)...)
	keys := map[string]string{}
	for _, file := range strings.Split(out, "\n==> ")[1:] {
		fname, body, _ := strings.Cut(file, "\n")
		if iface != "" && !strings.HasPrefix(fname, iface+".") && !strings.HasPrefix(fname, "."+iface+".") {
			continue
		}
		var found []string
		if strings.HasSuffix(fname, ".key") || strings.Contains(fname, ".psk.") {
			found = append(found, strings.TrimSpace(body))
		}
		for _, m := range keyLine.FindAllStringSubmatch(body, -1) {
			found = append(found, m[1])
		}
		for _, k := range found {
			if len(k) == 44 && k != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" && keys[k] == "" {
				keys[k] = fname
			}
		}
	}
	return keys, err
}

// collectKeys records every private and preshared key now on a node: in key
// files, and in configs and their backups.
func (l *lab) collectKeys() {
	l.t.Helper()
	for _, name := range slices.Sorted(maps.Keys(l.nodes)) {
		nd := l.nodes[name]
		keys, err := nodeKeys(sudo(), nd.wgDir, nd.iface)
		if err != nil {
			l.t.Errorf("reading the keys on %s: %v", name, err)
		}
		for k, file := range keys {
			if l.keys[k] == "" {
				l.keys[k] = name + ":" + file
			}
		}
	}
}

// checkLeaks fails the test if a key that was on any node appears in what
// wglink printed, the state file, its backup or the inventory.
func (l *lab) checkLeaks() {
	l.collectKeys()
	places := map[string]string{"wglink's output": l.seen.String()}
	for _, f := range []string{"wglink.state.json", "wglink.state.json.bak", "wglink.yaml"} {
		if b, err := os.ReadFile(filepath.Join(l.dir, f)); err == nil {
			places[f] = string(b)
		}
	}
	if len(l.keys) == 0 && len(l.nodes) > 0 && !l.t.Failed() {
		l.t.Errorf("the leak check found no keys on %d nodes; is it reading their files?", len(l.nodes))
	}
	for key, from := range l.keys {
		for where, text := range places {
			if strings.Contains(text, key) {
				l.t.Errorf("the key from %s is in %s", from, where)
			}
		}
	}
}

// mustOn is on, failing the test if the command fails.
func (l *lab) mustOn(name string, argv ...string) string {
	l.t.Helper()
	out, err := l.on(name, argv...)
	if err != nil {
		l.t.Fatalf("on %s: %s: %v\n%s", name, strings.Join(argv, " "), err, out)
	}
	return out
}

// ping checks that from reaches addr, allowing a few seconds for handshakes.
func (l *lab) ping(from, addr string) {
	l.t.Helper()
	var out string
	var err error
	for range 5 {
		if out, err = l.on(from, "ping", "-c", "1", "-W", "1", addr); err == nil {
			return
		}
	}
	l.t.Errorf("%s can't ping %s: %v\n%s", from, addr, err, out)
}

// nodeFile reads a file in a node's /etc/wireguard.
func (l *lab) nodeFile(name, file string) string {
	l.t.Helper()
	out, err := output(append(sudo(), "cat", filepath.Join(l.nodes[name].wgDir, file))...)
	if err != nil {
		l.t.Fatalf("reading %s on %s: %v", file, name, err)
	}
	return out
}

// ifindex returns an interface's index on a node, which changes when it's recreated.
func (l *lab) ifindex(name, iface string) string {
	l.t.Helper()
	out := l.mustOn(name, "cat", "/sys/class/net/"+iface+"/ifindex")
	return strings.TrimSpace(out)
}

// addrs reads the tunnel addresses wglink recorded for a network.
func (l *lab) addrs(network string) map[string]string {
	l.t.Helper()
	var st struct {
		Networks map[string]struct {
			Members map[string]struct {
				IP string `json:"ip"`
			} `json:"members"`
		} `json:"networks"`
	}
	data, err := os.ReadFile(filepath.Join(l.dir, "wglink.state.json"))
	if err != nil {
		l.t.Fatal(err)
	}
	if err := json.Unmarshal(data, &st); err != nil {
		l.t.Fatal(err)
	}
	out := map[string]string{}
	for name, m := range st.Networks[network].Members {
		out[name] = m.IP
	}
	return out
}
