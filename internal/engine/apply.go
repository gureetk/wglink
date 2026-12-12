package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/wgconf"
)

// Logf reports progress.
type Logf func(format string, args ...any)

// Apply makes the nodes match the plan. It stops at the first failure;
// everything done before that is recorded, so running apply again resumes.
// It drops a member from the state file only with a removal the plan
// lists, so a plan that --node or --net narrows shows all it forgets.
//
// It holds the inventory's lock from its first step to its last, and
// before the first it checks that wglink.yaml and the state file are still
// the ones the plan was made from: if another command changed either since,
// as while this one waited at its prompt, it returns a *ChangedError and
// changes nothing.
func (s *Session) Apply(ctx context.Context, p *Plan, logf Logf) error {
	if len(p.Problems) > 0 {
		return errors.New("the plan has problems; fix them and plan again")
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()

	// The members the state file records before this apply adds any.
	had := map[[2]string]bool{}
	for network, sn := range s.State.Networks {
		for name := range sn.Members {
			had[[2]string{network, name}] = true
		}
	}

	// Removals go first so their addresses and ports are free again. A
	// rename's removal frees nothing: the member keeps its address. One
	// that changes only the state file runs nothing on the node.
	for _, r := range p.Removals {
		switch {
		case r.Gone:
			logf("%s: no longer in wglink.yaml; forgot its %s", r.Node, r.Iface)
		case r.Forget && s.manual(r.Node):
			logf("%s: forgot %s; delete its config on %s by hand", r.Node, r.Iface, r.Node)
		case r.Forget:
			logf("%s: %s is no longer there; forgot it", r.Node, r.Iface)
		default:
			nd, err := s.Node(r.Node)
			if err != nil {
				return err
			}
			kept := false
			err = s.timed(ctx, func(ctx context.Context) (err error) {
				kept, err = nd.Remove(ctx, r.Iface)
				return err
			})
			if err != nil {
				return fmt.Errorf("removing %s from %s: %w", r.Iface, r.Node, err)
			}
			if kept {
				logf("%s: removed wglink's files for %s; the link %s isn't a WireGuard interface, so it stays as it is", r.Node, r.Iface, r.Iface)
			} else {
				logf("%s: removed %s", r.Node, r.Iface)
			}
		}
		switch {
		case r.Unrecorded:
			// Not in the state file, whatever network its marker names:
			// this inventory's network of that name keeps its record.
			continue
		case r.Renamed:
			s.forgetIface(r.Network, r.Node)
		default:
			s.forget(r.Network, r.Node)
			// A network deleted from wglink.yaml goes with its last
			// member, in the same save: an apply cut off later leaves no
			// empty record that a plan with nothing else to do keeps.
			s.pruneNetwork(p, r.Network)
		}
		if err := s.SaveState(); err != nil {
			return err
		}
	}

	// Phase 1: every member gets a key, made on its own node.
	for _, np := range p.Networks {
		for _, mp := range np.Members {
			if !mp.NewKey || mp.Action == Skip {
				continue
			}
			nd, err := s.Node(mp.Node)
			if err != nil {
				return err
			}
			var pub string
			created := true
			err = s.timed(ctx, func(ctx context.Context) (err error) {
				if mp.Rotate {
					pub, err = nd.RotateKey(ctx, np.Iface)
				} else {
					pub, created, err = nd.EnsureKey(ctx, np.Iface)
				}
				return err
			})
			if err != nil {
				return fmt.Errorf("creating a key on %s: %w", mp.Node, err)
			}
			if !created {
				// The plan found no key there, and the node kept one it
				// has now: a key that came after the plan, as when another
				// inventory set up an interface of this name in the
				// meantime. Recorded with it, the member would make that
				// interface this inventory's to the next plan, also if
				// this apply stops before it gets to the node's config, so
				// it stops here, before anything records the member.
				return &node.StaleError{Err: fmt.Errorf("%s has a key for %s that wasn't there when wglink planned to create %s, as when another wglink inventory set it up in the meantime, so wglink didn't record %s in network %s and changed nothing there; plan again",
					mp.Node, np.Iface, np.Iface, mp.Node, np.Name)}
			}
			if other := p.keyOwner(np.Name, pub, mp.Node); other != "" {
				return fmt.Errorf("%s reported the same public key for %s as %s has; stopped before any config uses it, so check both nodes", mp.Node, np.Iface, other)
			}
			p.keys[np.Name][mp.Node] = pub
			s.State.Net(np.Name).Member(mp.Node).PubKey = pub
			if err := s.SaveState(); err != nil {
				return err
			}
			if mp.Rotate {
				logf("%s: made a new key for %s", mp.Node, np.Iface)
			} else {
				logf("%s: created a key for %s", mp.Node, np.Iface)
			}
		}
	}

	// Then preshared keys, stored on both members of a pair before either
	// config refers to them.
	for _, np := range p.Networks {
		if err := s.storePSKs(ctx, p, np, logf); err != nil {
			return err
		}
	}

	// Phase 2: configs, one node at a time, now that every key is known.
	for _, np := range p.Networks {
		sn := s.State.Net(np.Name)
		if np.New6 {
			logf("network %s: picked IPv6 subnet %s at random", np.Name, np.Subnet6)
		}
		sn.Iface, sn.Subnet, sn.Subnet6, sn.Port = np.Iface, np.Subnet, np.Subnet6, np.Port
		for _, mp := range np.Members {
			if mp.Action == Skip {
				continue
			}
			if s.manual(mp.Node) {
				// Nothing to write; export records what the device was given,
				// including the public key of the pair the config was made
				// for, which plan compares with wglink.yaml's (planManual).
				sm := sn.Member(mp.Node)
				sm.IP = mp.Addr
				if sm.Applied == "" {
					sm.PubKey = p.keys[np.Name][mp.Node]
				}
				continue
			}
			text := wgconf.Render(mp.config(p.keys[np.Name]))
			sm := sn.Member(mp.Node)
			sm.IP, sm.PubKey = mp.Addr, p.keys[np.Name][mp.Node]
			if mp.Action == Keep || mp.forwardOnly {
				// Nothing to write: the config there is this one. A hub
				// that doesn't forward only gets forwarding turned on.
				sm.Applied = wgconf.Hash(text)
				if mp.forwardOnly {
					if err := s.forward(ctx, np, mp, text, logf); err != nil {
						return err
					}
				}
				continue
			}
			// The state file records the member, and the network's
			// interface name, before the config is written: a write that
			// fails with the file already in place then leaves a config
			// the next plan knows as this inventory's (recordedOn).
			if err := s.SaveState(); err != nil {
				return err
			}
			if err := s.write(ctx, p, np, mp, text, logf); err != nil {
				var stale *node.StaleError
				if errors.As(err, &stale) && !had[[2]string{np.Name, mp.Node}] {
					// The node refused the write because it isn't as the
					// plan found it, and kept the config it has, which is
					// not from this apply: as when another inventory set
					// the interface up in the meantime. The record this
					// apply made of the member a moment ago would make
					// that config this inventory's to the next plan, so
					// it goes again.
					delete(sn.Members, mp.Node)
					if serr := s.SaveState(); serr != nil {
						return fmt.Errorf("%w; and the state file still records %s as a member of %s: %v", err, mp.Node, np.Name, serr)
					}
				}
				return err
			}
			sm.Applied = wgconf.Hash(text)
			if err := s.SaveState(); err != nil {
				return err
			}
		}
	}
	// A former member's record went with its removal above, if the plan
	// lists one. The others stay: a node that wasn't reached, and one that
	// --node leaves out, keep theirs until a plan that includes them
	// lists them (planRemovals, planForgets).
	s.pruneState(p)
	return s.SaveState()
}

// config is the config apply writes for a member: the one the plan worked
// out, with each peer's public key from keys, the network's keys as apply
// has them once it has made the new ones. A peer the plan gave a
// placeholder has its new key there; every other peer's is the plan's.
func (mp *MemberPlan) config(keys map[string]string) wgconf.Interface {
	want := mp.want
	want.Peers = slices.Clone(want.Peers)
	for i, peer := range want.Peers {
		if key := keys[peer.Name]; key != "" {
			want.Peers[i].PublicKey = key
		}
	}
	return want
}

// write installs one member's config and checks the node kept it intact.
func (s *Session) write(ctx context.Context, p *Plan, np *NetPlan, mp *MemberPlan, text []byte, logf Logf) error {
	nd, err := s.Node(mp.Node)
	if err != nil {
		return err
	}
	mode := wgconf.Restart
	var have []byte
	if mp.Action == Live {
		// The plan compared the config there with this one, and a new key
		// changes only a peer: wg syncconf loads it. Live is right only
		// over the config the plan saw. The node may hold another by now,
		// as when its timer undid a change in the meantime, so it gets the
		// one the plan saw and refuses the write over any other.
		mode, have = wgconf.Live, mp.was.Config
	}
	w := node.Write{Iface: np.Iface, Config: text, Mode: mode, Have: have, Adopt: p.opts.Adopt, KeepPSKs: p.keptPSKs(np.Name, mp.Node)}
	if mp.was == nil || mp.was.Conf == node.ConfNone {
		// The plan found no config there. One that is there by now, as
		// from another inventory that manages the node, is one the plan
		// never saw and never asked --adopt or the state file about, so
		// the node refuses the write if it finds one.
		w.New = true
	}
	fresh, confirm := s.confirmer(mp.Node)
	confirm = confirm && !p.opts.NoRevert && s.canRevert(p, mp.Node)
	if confirm {
		w.Revert = s.RevertAfter
	}
	var got []byte
	err = s.timed(ctx, func(ctx context.Context) (err error) {
		got, err = nd.Write(ctx, w)
		return err
	})
	if err != nil {
		// A write can fail with the node's timer already set, as when the
		// new config doesn't load. The timer then undoes what was written.
		var armed *node.ArmedError
		if errors.As(err, &armed) {
			return fmt.Errorf("writing %s on %s: %w; %s had set its timer by then, and undoes the change within %s", np.Iface, mp.Node, err, mp.Node, s.RevertAfter)
		}
		return fmt.Errorf("writing %s on %s: %w", np.Iface, mp.Node, err)
	}
	if wgconf.Hash(got) != wgconf.Hash(text) {
		if confirm {
			return fmt.Errorf("%s on %s doesn't match what was sent, so wglink didn't confirm the change, and %s undoes it within %s; check the file by hand if it happens again", np.Iface, mp.Node, mp.Node, s.RevertAfter)
		}
		return fmt.Errorf("%s on %s doesn't match what was sent; check the file by hand", np.Iface, mp.Node)
	}
	if confirm {
		// A new connection proves the change didn't cut wglink off.
		check := node.Node{Runner: fresh, Dir: nd.Dir, Service: nd.Service}
		if err := s.timed(ctx, func(ctx context.Context) error { return check.Confirm(ctx, np.Iface) }); err != nil {
			return fmt.Errorf("couldn't confirm the change to %s on %s, so %s: %w", np.Iface, mp.Node, s.undoes(np, mp), err)
		}
	}
	verb := map[Action]string{Create: "created", Live: "updated live", Restart: "restarted", Start: "started"}[mp.Action]
	logf("%s: %s %s", mp.Node, verb, np.Iface)
	return nil
}

// forward turns on forwarding for a hub's interface that the plan found up
// without it, and changes nothing else there (node.Forward): no file, no
// unit and no timer, and a change that waits for its confirmation stays
// as it is. It sets no timer to undo it and confirms nothing over a new
// connection, as a write does: turning forwarding on changes no address,
// route, port or key, so it can't cut wglink off from the node, and there
// is no file to put back. The node turns it on only over the config the
// plan saw, on an interface that is still up, and otherwise changes
// nothing and returns a *node.StaleError.
func (s *Session) forward(ctx context.Context, np *NetPlan, mp *MemberPlan, text []byte, logf Logf) error {
	nd, err := s.Node(mp.Node)
	if err != nil {
		return err
	}
	if err := s.timed(ctx, func(ctx context.Context) error { return nd.Forward(ctx, np.Iface, text, mp.was.Config) }); err != nil {
		return fmt.Errorf("turning on forwarding for %s on %s: %w", np.Iface, mp.Node, err)
	}
	logf("%s: turned on forwarding for %s", mp.Node, np.Iface)
	return nil
}

// undoes says what mp's node does, once its timer runs out, about a change
// to np's interface that wglink couldn't confirm. That depends on what the
// change replaced, which the plan saw: the timer can put a config back,
// but for a change that made the interface's config it can only take the
// interface down again.
func (s *Session) undoes(np *NetPlan, mp *MemberPlan) string {
	was := mp.was
	switch {
	case was != nil && was.Pending != node.NotPending:
		// The node goes by the first change that wasn't confirmed, which
		// an earlier apply made.
		return fmt.Sprintf("%s goes back within %s to what it had before the first change that wasn't confirmed: the config from then, or no %s if that change set it up",
			mp.Node, s.RevertAfter, np.Iface)
	case replacesRunning(was):
		return fmt.Sprintf("%s takes wglink's %s down within %s and deletes its config; the %s that ran there before, which --adopt replaced, doesn't come back, since wglink has no config to start it from",
			mp.Node, np.Iface, s.RevertAfter, np.Iface)
	case was == nil || was.Conf == node.ConfNone:
		return fmt.Sprintf("%s takes %s down again within %s and deletes its config", mp.Node, np.Iface, s.RevertAfter)
	}
	return fmt.Sprintf("%s puts the previous config back within %s", mp.Node, s.RevertAfter)
}

// replacesRunning reports whether a write to an interface the plan found
// as was replaces a WireGuard interface that runs without a config in the
// node's directory, as --adopt allows. A node's timer can't undo that: it
// takes wglink's interface down, and has nothing to start the earlier one
// from.
func replacesRunning(was *node.Iface) bool {
	return was != nil && was.Conf == node.ConfNone && was.Up && was.Link == node.LinkWireGuard
}

// pruneState drops networks that are gone from wglink.yaml and have no members left.
func (s *Session) pruneState(p *Plan) {
	for name := range s.State.Networks {
		s.pruneNetwork(p, name)
	}
}

// pruneNetwork drops a network's record if the network is gone from
// wglink.yaml and has no members left.
func (s *Session) pruneNetwork(p *Plan, name string) {
	sn, ok := s.State.Networks[name]
	if _, inInv := s.Inv.Networks[name]; ok && !inInv && len(sn.Members) == 0 && p.inNetScope(name) {
		delete(s.State.Networks, name)
	}
}

func (s *Session) forget(network, nodeName string) {
	if sn, ok := s.State.Networks[network]; ok {
		delete(sn.Members, nodeName)
	}
}

// forgetIface forgets what belonged to a member's interface that a rename
// removed: its public key, whose private key the removal deleted, and the
// hash of its config. The member keeps its recorded address, so an apply
// that stops before the new interface exists doesn't renumber it: the
// next plan gives it the same address. The network keeps its subnets and
// port, and its recorded interface name until the new one is written.
func (s *Session) forgetIface(network, nodeName string) {
	if sn, ok := s.State.Networks[network]; ok {
		if sm := sn.Members[nodeName]; sm != nil {
			sm.PubKey, sm.Applied = "", ""
		}
	}
}

func (s *Session) timed(ctx context.Context, fn func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	return fn(ctx)
}
