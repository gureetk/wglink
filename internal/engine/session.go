// Package engine plans, applies and reports on wglink networks: it probes
// nodes, resolves addresses, renders configs and changes only what differs.
package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/state"
)

// StatusTimeout bounds each command of a status check on a node, so that a
// dead node doesn't stall it. "wglink status" and the dashboard's checks set
// it as their Session's Timeout; plan and apply keep the longer default.
const StatusTimeout = 30 * time.Second

// Session is an inventory, its state and the way to reach each node.
type Session struct {
	Dir   string
	Inv   *config.Inventory
	State *state.State

	// Timeout bounds each command on a node.
	Timeout time.Duration
	// Parallel bounds how many nodes are contacted at once.
	Parallel int
	// RevertAfter is how long an SSH node waits for wglink to confirm a
	// change, over a new connection, before undoing it.
	RevertAfter time.Duration

	// read is what wglink.yaml and the state file held when Open read
	// them: what this session's plans are made from. Nil for a session
	// made with New, whose caller read them.
	read *filesRead
	// stateErr is why the state file couldn't be read, in a session from
	// OpenForRebuild. Its State is then an empty one.
	stateErr error

	// Hooks for tests.
	clock     func() time.Time // nil means time.Now
	newRunner func(n *config.Node) (runner.Runner, error)
	wgDir     func(node string) string
	fresh     func(node string) (runner.Runner, bool)
	host      func(ctx context.Context, node string) (string, error) // for an SSH node, what ssh -G says its host is

	mu        sync.Mutex
	runners   map[string]runner.Runner
	muxDir    string
	endpoints map[string]config.Endpoint
}

// filesRead is the content of an inventory's two files as a session read
// them, or wrote them since.
type filesRead struct {
	inv   []byte // wglink.yaml
	state []byte // the state file; nil if there is none
}

// Open loads wglink.yaml and wglink.state.json from dir, and remembers
// what each held, so that a command which goes on to change the state file
// or nodes can tell, once it holds the lock, whether its plan was made
// from what is still there (see lock).
func Open(dir string) (*Session, error) { return open(dir, false) }

// OpenForRebuild is Open for "state rebuild", the command that recovers
// the state file: a state file that is there and can't be read, because
// it is damaged, has another version or holds a value wglink never
// records, doesn't stop it. The session then has an empty state, and
// PlanRebuild reports why (RebuildPlan.Unreadable). What the file held is
// remembered as for any session, so SaveRebuild still notices if another
// command replaced it in the meantime, and keeps a copy of it.
func OpenForRebuild(dir string) (*Session, error) { return open(dir, true) }

func open(dir string, forRebuild bool) (*Session, error) {
	path := filepath.Join(dir, config.FileName)
	invData, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	inv, err := config.Parse(path, invData)
	if err != nil {
		return nil, err
	}
	stPath := filepath.Join(dir, state.FileName)
	stData, err := os.ReadFile(stPath)
	var st *state.State
	var stateErr error
	switch {
	case errors.Is(err, fs.ErrNotExist):
		st, stData = state.New(), nil
	case err != nil:
		// A file that can't even be opened couldn't be kept aside either.
		return nil, err
	default:
		if stData == nil {
			stData = []byte{}
		}
		if st, err = state.Parse(stPath, stData); err != nil {
			if !forRebuild {
				return nil, state.Unreadable(err)
			}
			st, stateErr = state.New(), err
		}
	}
	s := New(dir, inv, st)
	s.read = &filesRead{inv: invData, state: stData}
	s.stateErr = stateErr
	return s, nil
}

// ChangedError says that wglink.yaml or the state file is no longer what a
// command read before it planned: another wglink command, or an edit,
// changed it in the meantime. The command has changed nothing.
type ChangedError struct {
	File string // the file's name
}

func (e *ChangedError) Error() string {
	return e.File + " changed since this command read it (another wglink command, or an edit), so the plan no longer fits it and wglink changed nothing; run the command again"
}

// lock takes the inventory's lock for a command that is about to change
// the state file, wglink.yaml or nodes, then reads wglink.yaml and the
// state file again and compares them with what the session's plan was
// made from. If either differs, it gives the lock back and returns a
// *ChangedError: a plan made from older files would write older configs
// to nodes and save an older state over what another command recorded.
//
// The lock is taken only now, not when the session opens, so that a
// command which waits at a prompt, or a dashboard that shows a plan, keeps
// nobody else from working. From here until the returned func is called,
// no other wglink command changes either file; SaveState keeps the
// session's record of the state file current.
func (s *Session) lock() (unlock func(), err error) {
	unlock, err = state.Lock(s.Dir)
	if err != nil {
		return nil, err
	}
	if err := s.unchanged(); err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}

// unchanged checks that wglink.yaml and the state file hold what this
// session read, byte for byte. A state file that came into being or went
// away counts as changed. A session made with New has no record of what
// its caller read, and checks nothing.
func (s *Session) unchanged() error {
	if s.read == nil {
		return nil
	}
	inv, err := os.ReadFile(filepath.Join(s.Dir, config.FileName))
	if err != nil {
		return err
	}
	if !bytes.Equal(inv, s.read.inv) {
		return &ChangedError{File: config.FileName}
	}
	st, err := os.ReadFile(filepath.Join(s.Dir, state.FileName))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		st = nil
	case err != nil:
		return err
	case st == nil:
		st = []byte{}
	}
	if (st == nil) != (s.read.state == nil) || !bytes.Equal(st, s.read.state) {
		return &ChangedError{File: state.FileName}
	}
	return nil
}

// New returns a session over an already loaded inventory and state.
func New(dir string, inv *config.Inventory, st *state.State) *Session {
	return &Session{
		Dir: dir, Inv: inv, State: st,
		Timeout:     2 * time.Minute,
		Parallel:    8,
		RevertAfter: time.Minute,
		runners:     map[string]runner.Runner{},
		endpoints:   map[string]config.Endpoint{},
	}
}

// now is the time, for the names of backups.
func (s *Session) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// Runner returns the runner for a node, building it on first use.
func (s *Session) Runner(name string) (runner.Runner, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.runnerLocked(name)
}

func (s *Session) runnerLocked(name string) (runner.Runner, error) {
	if r, ok := s.runners[name]; ok {
		return r, nil
	}
	n, ok := s.Inv.Nodes[name]
	if !ok {
		return nil, fmt.Errorf("no node named %s", name)
	}
	var r runner.Runner
	var err error
	if s.newRunner != nil {
		r, err = s.newRunner(n)
	} else {
		r, err = s.build(n)
	}
	if err != nil {
		return nil, err
	}
	s.runners[name] = r
	return r, nil
}

func (s *Session) build(n *config.Node) (runner.Runner, error) {
	switch n.Reach() {
	case config.ReachSSH:
		if s.muxDir == "" {
			dir, err := runner.MuxDir()
			if err != nil {
				return nil, fmt.Errorf("ssh control directory: %w", err)
			}
			s.muxDir = dir
		}
		return runner.SSH{Dest: n.SSH, Sudo: n.Sudo, Config: os.Getenv("WGLINK_SSH_CONFIG"), MuxDir: s.muxDir}, nil
	case config.ReachLocal:
		return runner.Local{Sudo: n.Sudo}, nil
	case config.ReachExec:
		return runner.Exec{Prefix: n.Exec}, nil
	case config.ReachPCT:
		host, err := s.runnerLocked(n.PCT.Via)
		if err != nil {
			return nil, err
		}
		return runner.PCT(host, n.PCT.VMID), nil
	case config.ReachQM:
		host, err := s.runnerLocked(n.QM.Via)
		if err != nil {
			return nil, err
		}
		return runner.QM{Host: host, VMID: n.QM.VMID, Timeout: s.Timeout}, nil
	}
	return nil, fmt.Errorf("node %s has no reach method", n.Name)
}

// Node returns the script runner for a node.
func (s *Session) Node(name string) (node.Node, error) {
	r, err := s.Runner(name)
	if err != nil {
		return node.Node{}, err
	}
	dir := ""
	if s.wgDir != nil {
		dir = s.wgDir(name)
	}
	return node.Node{Runner: r, Dir: dir, Service: s.Inv.Nodes[name].Service}, nil
}

// confirmer returns a runner that opens a new connection to the node, and
// whether a change to the node is confirmed over it and undone by a timer
// on the node if it isn't. Only a node that wglink reaches over its own SSH
// connection gets both: that connection can run through the tunnel being
// changed, and the timer needs a node wglink connects to itself. Others
// have neither, though they can lose their path too: a local node is this
// machine; an exec node is reached through whatever its command does, which
// wglink can't see; a guest (pct, qm) is reached through its host, so a
// change to the host's own tunnel cuts the guest off with it (the host's
// timer, if it has one, undoes that change), while one to the guest's own
// tunnel can't. A change that cuts those off has nothing to undo it.
// checkSSHPath warns about SSH nodes whose connection is the tunnel.
func (s *Session) confirmer(name string) (runner.Runner, bool) {
	if s.fresh != nil {
		return s.fresh(name)
	}
	r, err := s.Runner(name)
	if err != nil {
		return nil, false
	}
	if sr, ok := r.(runner.SSH); ok {
		return sr.Fresh(), true
	}
	return nil, false
}

// sshHost returns the host ssh connects to for a node reached over SSH, as
// ssh -G resolves it, and false for any other node or if ssh -G can't say.
func (s *Session) sshHost(ctx context.Context, name string) (string, bool) {
	if s.host != nil {
		h, err := s.host(ctx, name)
		return h, err == nil
	}
	r, err := s.Runner(name)
	if err != nil {
		return "", false
	}
	sr, ok := r.(runner.SSH)
	if !ok {
		return "", false
	}
	h, err := sr.Host(ctx)
	return h, err == nil
}

// Endpoint returns where peers dial a node: its endpoint setting, or for
// ssh nodes the host ssh connects to.
func (s *Session) Endpoint(ctx context.Context, name string) (config.Endpoint, error) {
	n := s.Inv.Nodes[name]
	if n.Endpoint != nil {
		return *n.Endpoint, nil
	}
	s.mu.Lock()
	e, ok := s.endpoints[name]
	s.mu.Unlock()
	if ok {
		return e, nil
	}
	r, err := s.Runner(name)
	if err != nil {
		return config.Endpoint{}, err
	}
	sshRunner, ok := r.(runner.SSH)
	if !ok {
		return config.Endpoint{}, fmt.Errorf("node %s: set endpoint (or \"none\")", name)
	}
	host, err := sshRunner.Host(ctx)
	if err != nil {
		return config.Endpoint{}, err
	}
	e, err = config.ParseEndpoint(host)
	if err != nil {
		return config.Endpoint{}, fmt.Errorf("node %s: ssh resolves to %q; set endpoint instead", name, host)
	}
	s.mu.Lock()
	s.endpoints[name] = e
	s.mu.Unlock()
	return e, nil
}

// Check probes a node without asking about any interface.
func (s *Session) Check(ctx context.Context, name string) (*node.Facts, error) {
	nd, err := s.Node(name)
	if err != nil {
		return nil, err
	}
	return nd.Probe(ctx, nil)
}

// SaveState writes the state file. Like state.Save, it drops member
// addresses the recorded subnet can't hold and never writes a file Load
// would refuse. Its callers hold the inventory's lock (see lock).
func (s *Session) SaveState() error {
	data, err := s.State.Write(s.Dir)
	if err != nil {
		return err
	}
	if s.read != nil {
		s.read.state = data
	}
	return nil
}

// each runs fn for every name, at most Parallel at a time, and returns
// errors by name.
func (s *Session) each(ctx context.Context, names []string, fn func(ctx context.Context, name string) error) map[string]error {
	sort.Strings(names)
	errs := map[string]error{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	limit := make(chan struct{}, max(1, s.Parallel))
	for _, name := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			limit <- struct{}{}
			defer func() { <-limit }()
			ctx, cancel := context.WithTimeout(ctx, s.Timeout)
			defer cancel()
			if err := fn(ctx, name); err != nil {
				mu.Lock()
				errs[name] = err
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return errs
}
