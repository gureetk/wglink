//go:build integration

package integration

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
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
