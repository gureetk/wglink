//go:build integration

package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Tests for CF-04 with real wglink processes: commands on one inventory
// that run at the same time, and inventories that share a node.

// lockedBuf is a buffer that a process writes to while a test reads it.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *lockedBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *lockedBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// prompted is a wglink command that waits at its prompt.
type prompted struct {
	l    *lab
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  *lockedBuf
	done chan error
}

// startAtPrompt runs wglink on a terminal, script(1)'s, so that apply shows
// its plan and asks, and returns once it asks. Its terminal's hang-up at
// the end is ignored: a wireguard-go that wg-quick started for an exec
// node from that terminal would end with it.
func (l *lab) startAtPrompt(args ...string) *prompted {
	l.t.Helper()
	argv := append([]string{bin, "--dir", l.dir}, args...)
	for i, a := range argv {
		argv[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	cmd := exec.Command("script", "-qfec", "trap '' HUP; exec "+strings.Join(argv, " "), "/dev/null")
	cmd.Env = append(append(os.Environ(), *l.env...), "NO_COLOR=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		l.t.Fatal(err)
	}
	r := &prompted{l: l, cmd: cmd, in: in, out: &lockedBuf{}, done: make(chan error, 1)}
	cmd.Stdout, cmd.Stderr = r.out, r.out
	l.collectKeys()
	if err := cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	go func() { r.done <- cmd.Wait() }()
	for deadline := time.Now().Add(90 * time.Second); !strings.Contains(r.out.String(), "Apply these changes?"); time.Sleep(100 * time.Millisecond) {
		select {
		case err := <-r.done:
			l.t.Fatalf("wglink %s ended before its prompt: %v\n%s", strings.Join(args, " "), err, r.out.String())
		default:
		}
		if time.Now().After(deadline) {
			cmd.Process.Kill()
			l.t.Fatalf("wglink %s didn't ask:\n%s", strings.Join(args, " "), r.out.String())
		}
	}
	return r
}

// answer answers the prompt and returns what the command printed once it ends.
func (r *prompted) answer(a string) (string, error) {
	r.l.t.Helper()
	io.WriteString(r.in, a+"\n")
	var err error
	select {
	case err = <-r.done:
	case <-time.After(4 * time.Minute):
		r.cmd.Process.Kill()
		r.l.t.Fatalf("no end after the answer:\n%s", r.out.String())
	}
	r.in.Close()
	out := r.out.String()
	r.l.seen.WriteString(out)
	r.l.collectKeys()
	return out, err
}

// inventoryFile reads a file in the inventory's directory, "" if there is none.
func (l *lab) inventoryFile(name string) string {
	l.t.Helper()
	data, err := os.ReadFile(filepath.Join(l.dir, name))
	if err != nil && !os.IsNotExist(err) {
		l.t.Fatal(err)
	}
	return string(data)
}

// recordedMember is a member as the state file records it.
type recordedMember struct {
	IP     string `json:"ip"`
	PubKey string `json:"pubkey"`
}

// recorded reads the members the state file records for a network.
func (l *lab) recorded(network string) map[string]recordedMember {
	l.t.Helper()
	var st struct {
		Networks map[string]struct {
			Members map[string]recordedMember `json:"members"`
		} `json:"networks"`
	}
	if data := l.inventoryFile("wglink.state.json"); data != "" {
		if err := json.Unmarshal([]byte(data), &st); err != nil {
			l.t.Fatal(err)
		}
	}
	return st.Networks[network].Members
}

// unreachableFor makes a node's exec wrapper fail as an unreachable SSH host
// does, until the function it returns is called.
func (l *lab) unreachableFor(name string) (back func()) {
	l.t.Helper()
	wrapper := l.nodes[name].run[0]
	plain, err := os.ReadFile(wrapper)
	if err != nil {
		l.t.Fatal(err)
	}
	put := func(text []byte) {
		// A new file renamed into place: a shell may be reading the old one.
		if err := os.WriteFile(wrapper+".new", text, 0o755); err != nil {
			l.t.Fatal(err)
		}
		if err := os.Rename(wrapper+".new", wrapper); err != nil {
			l.t.Fatal(err)
		}
	}
	put([]byte("#!/bin/sh\necho 'ssh: connect to host " + name + " port 22: Connection refused' >&2\nexit 255\n"))
	return func() { put(plain) }
}

// atOnce is a wglink command for runAtOnce, and how it ended.
type atOnce struct {
	dir  string
	args []string
	out  string
	err  error
}

// runAtOnce starts the commands at the same moment and waits for all.
func runAtOnce(env []string, runs []*atOnce) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, r := range runs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			cmd := exec.Command(bin, append([]string{"--dir", r.dir}, r.args...)...)
			cmd.Env = append(os.Environ(), env...)
			out, err := cmd.CombinedOutput()
			r.out, r.err = string(out), err
		}()
	}
	close(start)
	wg.Wait()
}

// reach checks that from reaches addr within 15 seconds: the first
// handshake after an interface restarts can be lost, and WireGuard tries
// again 5 seconds later.
func (l *lab) reach(from, addr string) {
	l.t.Helper()
	var out string
	var err error
	for start := time.Now(); time.Since(start) < 15*time.Second; {
		if out, err = l.on(from, "ping", "-c", "1", "-W", "1", addr); err == nil {
			return
		}
	}
	l.t.Errorf("%s can't reach %s: %v\n%s", from, addr, err, out)
}

// consistent checks a network end to end: plan has nothing to do, each
// member's interface runs the key the state file records, its peers run
// with that key, and every member reaches every other.
func (l *lab) consistent(t *testing.T, network string, members []string) {
	t.Helper()
	ll := l.in(t)
	if out, err := ll.tryWglink("plan"); err != nil || !strings.Contains(out, "Everything is up to date.") {
		t.Errorf("plan: %v\n%s", err, out)
	}
	rec := ll.recorded(network)
	iface := "wg-" + network
	for _, m := range members {
		got, err := ll.on(m, "wg", "show", iface, "public-key")
		if err != nil || strings.TrimSpace(got) != rec[m].PubKey {
			t.Errorf("%s runs %s with key %q, the state file records %q (%v)", m, iface, strings.TrimSpace(got), rec[m].PubKey, err)
		}
		peers, _ := ll.on(m, "wg", "show", iface, "peers")
		for _, o := range members {
			if o != m && !strings.Contains(peers, rec[o].PubKey) {
				t.Errorf("%s's %s has no peer with %s's recorded key", m, iface, o)
			}
		}
	}
	for _, m := range members {
		for _, o := range members {
			if o != m {
				ll.reach(m, rec[o].IP)
			}
		}
	}
}

// noLeftovers checks that a node's /etc/wireguard holds none of the files
// wglink's scripts have on their way.
func (l *lab) noLeftovers(t *testing.T, name string) {
	t.Helper()
	ents, err := os.ReadDir(l.nodes[name].wgDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		for _, suffix := range []string{".new", ".strip", ".raw", ".err", ".tmp"} {
			if strings.HasSuffix(e.Name(), suffix) {
				t.Errorf("%s: %s left in /etc/wireguard", name, e.Name())
			}
		}
	}
}

// TestCreateRaceThenAFailureElsewhere (Stage 3 sign-off, change 1): two
// inventories each have a network lab with interface wg-lab on alpha, and
// neither has set it up. The second's apply waits at its prompt while the
// first sets lab up; then the second is answered, and charlie, its other
// member, can't be reached. Before, the second apply asked alpha for a
// key, as its plan had found none, got the first inventory's, recorded
// alpha with it and stopped at charlie, before alpha's write, which would
// have refused. By that record the second inventory's next plan took the
// first's wg-lab for its own, and its apply changed it, without --adopt.
// Now the second apply stops at alpha's key and records nothing there.
func TestCreateRaceThenAFailureElsewhere(t *testing.T) {
	first := newLab(t)
	first.addExecNode("alpha", 1)
	first.addExecNode("bravo", 2)
	second := first.otherInventory()
	second.netnsNode("charlie", 3)
	second.addExisting("alpha")
	second.addExisting("charlie")
	first.wglink("connect", "alpha", "bravo", "--name", "lab")
	second.wglink("connect", "alpha", "charlie", "--name", "lab")

	b := second.startAtPrompt("apply")
	first.wglink("apply", "--yes")
	conf := first.nodeFile("alpha", "wg-lab.conf")
	key := first.nodeFile("alpha", "wg-lab.key")

	back := second.unreachableFor("charlie")
	out, err := b.answer("y")
	back()
	if err == nil || !strings.Contains(out, "alpha has a key for wg-lab that wasn't there when wglink planned to create wg-lab") {
		t.Errorf("the second inventory's apply, after the first set wg-lab up on alpha: %v\n%s", err, out)
	}
	if m, ok := second.recorded("lab")["alpha"]; ok {
		t.Errorf("the second inventory's state file records alpha in lab, with key %s", m.PubKey)
	}

	// The second inventory's next plan names the first's wg-lab as one it
	// doesn't record, and its apply goes no further than that plan.
	out, err = second.tryWglink("plan")
	if err == nil || !strings.Contains(out, "this inventory's state file doesn't record it") {
		t.Errorf("the second inventory's next plan: %v\n%s", err, out)
	}
	if out, err := second.tryWglink("apply", "--yes"); err == nil {
		t.Errorf("the second inventory's next apply went ahead:\n%s", out)
	}
	if first.nodeFile("alpha", "wg-lab.conf") != conf || first.nodeFile("alpha", "wg-lab.key") != key {
		t.Errorf("the second inventory changed the first's wg-lab on alpha")
	}
	if out, err := first.tryWglink("plan"); err != nil || !strings.Contains(out, "Everything is up to date.") {
		t.Errorf("the first inventory's plan afterwards: %v\n%s", err, out)
	}
	first.ping("alpha", first.addrs("lab")["bravo"])
}

// TestPromptThenRotate (CF-04, the report's case): an apply waits at its
// prompt while a rotate runs to the end; then the apply is answered. It
// stops, as wglink.yaml or the state file changed since its plan, and
// leaves rotate's state file, config and key as they are. Before, it
// saved its state file over rotate's, so the recorded and running keys
// differed.
func TestPromptThenRotate(t *testing.T) {
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.wglink("connect", "alpha", "bravo", "--name", "lab")
	l.wglink("apply", "--yes")
	l.wglink("net", "set", "lab", "--keepalive", "25")

	a := l.startAtPrompt("apply")
	if out := l.wglink("rotate", "lab", "--yes"); !strings.Contains(out, "Done.") {
		t.Fatalf("rotate while apply waits:\n%s", out)
	}
	state := l.inventoryFile("wglink.state.json")
	conf := l.nodeFile("alpha", "wg-lab.conf")
	key := strings.TrimSpace(l.mustOn("alpha", "wg", "show", "wg-lab", "public-key"))

	out, err := a.answer("y")
	if err == nil || !strings.Contains(out, "changed since this command read it") || strings.Contains(out, "Done.") {
		t.Errorf("the apply answered after the rotate: %v\n%s", err, out)
	}
	if l.inventoryFile("wglink.state.json") != state {
		t.Errorf("the apply saved its state file over rotate's")
	}
	if l.nodeFile("alpha", "wg-lab.conf") != conf {
		t.Errorf("the apply rewrote alpha's config")
	}
	if got := strings.TrimSpace(l.mustOn("alpha", "wg", "show", "wg-lab", "public-key")); got != key {
		t.Errorf("alpha runs key %s, rotate left %s", got, key)
	}
	l.consistent(t, "lab", []string{"alpha", "bravo"})
}

// TestParallelEdits (CF-04): many edits of wglink.yaml at once. Each one
// either is done and stays in the file, or is refused because another
// holds the lock. Before, edits that said they were done were lost (14
// and 16 of 24 in the sign-off's runs).
func TestParallelEdits(t *testing.T) {
	l := newLab(t)
	var runs []*atOnce
	for i := range 24 {
		runs = append(runs, &atOnce{dir: l.dir, args: []string{"net", "create", fmt.Sprintf("n%02d", i)}})
	}
	runAtOnce(*l.env, runs)
	inv := l.inventoryFile("wglink.yaml")
	done, refused := 0, 0
	for i, r := range runs {
		name := fmt.Sprintf("n%02d", i)
		switch {
		case r.err == nil:
			done++
			if !strings.Contains(inv, "\n  "+name+":") {
				t.Errorf("net create %s said it was done, but wglink.yaml has no %s", name, name)
			}
		case strings.Contains(r.out, "another wglink is changing"):
			refused++
		default:
			t.Errorf("net create %s: %v\n%s", name, r.err, r.out)
		}
	}
	if done == 0 {
		t.Errorf("none of the edits was done")
	}
	t.Logf("24 edits at once: %d done, %d refused", done, refused)
}

// TestEditWhileApplyRuns (CF-04): an edit of wglink.yaml while an apply
// holds the lock is refused, and the apply goes through. Before, the edit
// was made.
func TestEditWhileApplyRuns(t *testing.T) {
	l := newLab(t)
	members := []string{"alpha", "bravo", "charlie"}
	for i, m := range members {
		l.addExecNode(m, i+1)
	}
	l.wglink("connect", "alpha", "bravo", "charlie", "--name", "lab")
	l.wglink("apply", "--yes")
	l.wglink("net", "set", "lab", "--mtu", "1380") // a restart on each member
	done := make(chan *atOnce, 1)
	go func() {
		r := &atOnce{dir: l.dir, args: []string{"apply", "--yes"}}
		runAtOnce(*l.env, []*atOnce{r})
		done <- r
	}()
	// Wait until the apply holds the lock.
	lockPath := filepath.Join(l.dir, ".wglink.state.json.lock")
	held := false
	for range 400 {
		if f, err := os.OpenFile(lockPath, os.O_RDWR, 0); err == nil {
			if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
				held = true
			} else {
				syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			}
			f.Close()
		}
		if held {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !held {
		<-done
		t.Fatal("never saw the apply hold the lock")
	}
	inv := l.inventoryFile("wglink.yaml")
	if out, err := l.tryWglink("net", "set", "lab", "--keepalive", "40"); err == nil || !strings.Contains(out, "another wglink is changing") {
		t.Errorf("an edit while apply runs: %v\n%s", err, out)
	}
	r := <-done
	l.seen.WriteString(r.out)
	if r.err != nil || !strings.Contains(r.out, "Done.") {
		t.Errorf("apply: %v\n%s", r.err, r.out)
	}
	if l.inventoryFile("wglink.yaml") != inv {
		t.Errorf("wglink.yaml changed while apply held the lock")
	}
	l.consistent(t, "lab", members)
}

// TestTwoInventoriesCreateTheSameInterface (CF-04): two inventories each
// have a network lab with interface wg-lab on alpha, and both applies are
// answered at the same moment. One sets wg-lab up; the other stops, at
// alpha's key or at its config, says why, and doesn't record alpha. Before,
// key.sh runs collided ("mv: cannot stat wg-lab.key.new"), and the loser
// recorded alpha.
func TestTwoInventoriesCreateTheSameInterface(t *testing.T) {
	first := newLab(t)
	first.addExecNode("alpha", 1)
	first.addExecNode("bravo", 2)
	second := first.otherInventory()
	second.netnsNode("charlie", 3)
	second.addExisting("alpha")
	second.addExisting("charlie")
	first.wglink("connect", "alpha", "bravo", "--name", "lab")
	second.wglink("connect", "alpha", "charlie", "--name", "lab")

	a := first.startAtPrompt("apply")
	b := second.startAtPrompt("apply")
	var outA, outB string
	var errA, errB error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); outA, errA = a.answer("y") }()
	go func() { defer wg.Done(); outB, errB = b.answer("y") }()
	wg.Wait()
	if (errA == nil) == (errB == nil) {
		t.Fatalf("want exactly one apply to fail: first %v\n%s\nsecond %v\n%s", errA, outA, errB, outB)
	}
	winner, loser, loserOut, winPeer := first, second, outB, "bravo"
	if errA != nil {
		winner, loser, loserOut, winPeer = second, first, outA, "charlie"
	}
	if !strings.Contains(loserOut, "when wglink planned to create wg-lab") {
		t.Errorf("the apply that lost doesn't say why:\n%s", loserOut)
	}
	peers := strings.Fields(first.mustOn("alpha", "wg", "show", "wg-lab", "peers"))
	if len(peers) != 1 || peers[0] != winner.recorded("lab")[winPeer].PubKey {
		t.Errorf("alpha's wg-lab has peers %v, want only %s's", peers, winPeer)
	}
	if _, ok := loser.recorded("lab")["alpha"]; ok {
		t.Errorf("the state file of the inventory that lost records alpha in lab")
	}
	winner.consistent(t, "lab", []string{"alpha", winPeer})
	if out, err := loser.tryWglink("plan"); err == nil {
		t.Errorf("the next plan of the inventory that lost has no problem:\n%s", out)
	}
	first.noLeftovers(t, "alpha")
}
