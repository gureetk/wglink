package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/ipam"
	"github.com/gureetk/wglink/internal/state"
	"github.com/gureetk/wglink/internal/wgconf"
)

// Exported is a manual node's config, ready to load on the device once its
// private key is added.
type Exported struct {
	Config  []byte            // no PrivateKey line; preshared keys as "@peer" placeholders
	PSKs    map[string]string // the preshared keys, by peer
	Missing []string          // members left out because they have no key yet
	NoPSK   []string          // peers it has no preshared key for, as they couldn't be reached
	Plan    *Plan             // the plan it came from; not empty means apply is due
}

// ExportText is a manual node's config without its private key.
func ExportText(i wgconf.Interface, member string) []byte {
	// wglink runs nothing on the device, so a hub's own wg-quick turns on
	// forwarding there.
	i.ForwardHooks = true
	text := wgconf.Render(i)
	if _, rest, ok := bytes.Cut(text, []byte("\n")); ok {
		text = rest
	}
	head := fmt.Sprintf("# Exported by wglink for %s (network %s). wglink can't update this copy;\n# export again when wglink plan says so.\n", member, i.Network)
	return append([]byte(head), text...)
}

// Deliver hands an export's config to whoever loads it on the device: the
// CLI writes it to stdout or to a file. Export calls it under the
// inventory's lock, once it has checked that nothing changed since it
// planned, and before it stores or records anything: if it returns an
// error, no peer has stored a key and neither the state file nor
// wglink.yaml has changed, so the export can simply be run again. Only a
// config that has gone out is recorded, and only a key pair whose private
// key has gone out is saved.
type Deliver func(*Exported) error

// Export works out a manual member's config, delivers it, and records it as
// given, so plan can tell when it goes stale. The member's public key must
// already be in wglink.yaml. In a network with preshared keys, the config
// has a new one for each peer it can reach, and once it is delivered each
// of those peers stores its own; Export returns them for the config.
//
// The plan is made first, without the lock. Then Export takes the lock,
// checks that wglink.yaml and the state file are still the ones it planned
// from (a *ChangedError if not, with nothing delivered or stored), and
// holds the lock until the config is delivered, the keys are stored and
// the state file is saved.
//
// A peer that fails to store its key, once the config has gone out, doesn't
// stop the others, and the export is recorded all the same, with the keys
// the config has: plan then asks for the member to be exported again,
// naming that peer. The error says what failed, and Exported is returned
// with it.
func (s *Session) Export(ctx context.Context, network, member string, deliver Deliver) (*Exported, error) {
	return s.export(ctx, network, member, "", deliver)
}

// ExportNewKey is Export for a device that gets a new key pair, whose
// public key is pub: the config is worked out with pub as the member's key,
// and wglink.yaml gets pub once the config is delivered, before the lock
// is released, so that no other command sees one without the other.
func (s *Session) ExportNewKey(ctx context.Context, network, member, pub string, deliver Deliver) (*Exported, error) {
	if !wgconf.ValidKey(pub) {
		return nil, fmt.Errorf("the new public key for %s isn't a valid WireGuard key", member)
	}
	return s.export(ctx, network, member, pub, deliver)
}

func (s *Session) export(ctx context.Context, network, member, newKey string, deliver Deliver) (*Exported, error) {
	if deliver == nil {
		return nil, errors.New("export: nowhere to deliver the config")
	}
	if newKey != "" && s.manual(member) {
		s.Inv.Nodes[member].Manual.PubKey = newKey
	}
	e, ex, err := s.planExport(ctx, network, member, true)
	if err != nil {
		return ex, err
	}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	ex.Config = e.text
	if err := deliver(ex); err != nil {
		return nil, fmt.Errorf("%w; wglink stored and recorded nothing, so run the export again", err)
	}
	// The config is out: from here on, whatever fails, what it holds is
	// recorded as far as it can be.
	err = s.recordExport(ctx, e)
	if newKey != "" {
		if kerr := s.saveManualKey(member, newKey); kerr != nil {
			err = errors.Join(err, fmt.Errorf("couldn't save %s's new public key in %s: %w; it is %s: put it there by hand, under %s's manual: pubkey", member, config.FileName, kerr, newKey, member))
		}
	}
	if err != nil {
		return ex, fmt.Errorf("the config was given out, but: %w", err)
	}
	return ex, nil
}

// exporting is an export that is worked out and not yet recorded.
type exporting struct {
	n      *config.Network
	member string
	pub    string
	a      *ipam.Assigned
	text   []byte            // the config, as Exported.Config will have it
	psks   map[string]string // new preshared keys to store, by peer
	given  map[string]string // hashes of the preshared keys the device has, by peer
	ex     *Exported
}

// planExport works out a manual member's config: it plans the network,
// which probes its members, and makes the preshared keys the config gets.
// It stores nothing. Without fresh, it makes no preshared keys and takes
// the device to have the ones its peers have. When it fails after
// planning, it returns the plan in an Exported, for the caller to show.
func (s *Session) planExport(ctx context.Context, network, member string, fresh bool) (*exporting, *Exported, error) {
	n, ok := s.Inv.Networks[network]
	if !ok {
		return nil, nil, fmt.Errorf("no network named %s", network)
	}
	if _, ok := n.Member(member); !ok {
		return nil, nil, fmt.Errorf("%s isn't in network %s", member, network)
	}
	if !s.manual(member) {
		return nil, nil, fmt.Errorf("%s isn't a manual node; wglink sets it up with apply", member)
	}
	pub := s.Inv.Nodes[member].Manual.PubKey
	if pub == "" {
		return nil, nil, fmt.Errorf("%s has no public key yet", member)
	}
	p, err := s.Plan(ctx, Options{Networks: []string{network}})
	if err != nil {
		return nil, nil, err
	}
	if p.assigned[network] == nil {
		return nil, &Exported{Plan: p}, fmt.Errorf("can't work out addresses for %s", network)
	}
	if len(p.keyProblems) > 0 {
		return nil, &Exported{Plan: p}, fmt.Errorf("members of %s have public keys wglink can't trust; fix that before exporting", network)
	}

	want := s.desired(ctx, p, n, member)
	var missing []string
	want.Peers = slices.DeleteFunc(want.Peers, func(peer wgconf.Peer) bool {
		// A peer whose key apply is yet to make has a placeholder.
		if !wgconf.ValidKey(peer.PublicKey) {
			missing = append(missing, peer.Name)
			return true
		}
		return false
	})
	ex := &Exported{Missing: missing, Plan: p}
	given := map[string]string{} // hashes of the preshared keys, by peer
	for i, peer := range want.Peers {
		switch {
		case !peer.PresharedKey:
		case p.facts[peer.Name] == nil:
			want.Peers[i].PresharedKey = false
			ex.NoPSK = append(ex.NoPSK, peer.Name)
		case !fresh:
			if h := p.pskFile(n, peer.Name, member); h != "" {
				given[peer.Name] = h
			} else {
				want.Peers[i].PresharedKey = false
			}
		default:
			key, err := wgconf.GeneratePSK()
			if err != nil {
				return nil, nil, err
			}
			if ex.PSKs == nil {
				ex.PSKs = map[string]string{}
			}
			ex.PSKs[peer.Name], given[peer.Name] = key, wgconf.PSKHash(key)
		}
	}
	return &exporting{n: n, member: member, pub: pub, a: p.assigned[network], text: ExportText(want, member), psks: ex.PSKs, given: given, ex: ex}, ex, nil
}

// recordExport stores an export's new preshared keys on the member's peers
// and records the export in the state file. Its caller holds the
// inventory's lock, and has delivered the config.
//
// A peer that fails to store its key doesn't stop the others, and the
// export is recorded with every key the config has: the device has them
// all once it loads the config. Plan then finds that peer's key different
// from the one the device was given, and asks for an export again, naming
// the peer; until then, apply leaves that pair without a preshared key.
// The errors are returned, joined.
func (s *Session) recordExport(ctx context.Context, e *exporting) error {
	n, member := e.n, e.member
	var errs []error
	for _, peer := range slices.Sorted(maps.Keys(e.psks)) {
		nd, err := s.Node(peer)
		if err == nil {
			psk := map[string]string{member: e.psks[peer]}
			err = s.timed(ctx, func(ctx context.Context) error { return nd.SetPSKs(ctx, n.IfaceName(), psk) })
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("storing a preshared key for %s on %s: %w; \"wglink plan\" asks for %s to be exported again once %s can store it", member, peer, err, member, peer))
		}
	}
	a := e.a
	sn := s.State.Net(n.Name)
	if !sn.Subnet.IsValid() {
		sn.Iface, sn.Subnet, sn.Port = n.IfaceName(), a.Subnet, a.Port
	}
	if !sn.Subnet6.IsValid() {
		sn.Subnet6 = a.Subnet6
	}
	sm := sn.Member(member)
	sm.IP, sm.PubKey, sm.Applied, sm.PSKs = a.Addrs[member], e.pub, wgconf.Hash(e.text), nil
	if len(e.given) > 0 {
		sm.PSKs = e.given
	}
	if err := s.SaveState(); err != nil {
		errs = append(errs, fmt.Errorf("couldn't record the export in %s: %w", state.FileName, err))
	}
	e.ex.Config = e.text
	return errors.Join(errs...)
}

// saveManualKey saves a manual node's new public key in wglink.yaml. Its
// caller holds the inventory's lock, under which the file is the one this
// session read, so the edit is made to that text.
func (s *Session) saveManualKey(member, pub string) error {
	path := filepath.Join(s.Dir, config.FileName)
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	doc, err := config.ParseDoc(data)
	if err != nil {
		return err
	}
	if err := doc.SetNodeFields(member, config.Field{Key: "manual", Value: config.Flow{V: map[string]any{"pubkey": pub}}}); err != nil {
		return err
	}
	saved, err := doc.Write(path)
	if err != nil {
		return err
	}
	if s.read != nil {
		s.read.inv = saved
	}
	return nil
}
