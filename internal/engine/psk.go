package engine

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/state"
	"github.com/gureetk/wglink/internal/wgconf"
)

// pair is two members of a network, in order.
type pair [2]string

func pairOf(a, b string) pair {
	if a > b {
		a, b = b, a
	}
	return pair{a, b}
}

// pskState is whether a pair of members shares a preshared key once apply
// is done.
type pskState int

const (
	pskNone pskState = iota
	pskKeep          // they keep the one they have
	pskNew           // apply makes one and gives it to both
	// pskAsIs: apply writes one member of the pair and not the other, and
	// the one it writes keeps the key its config has, not the one it has
	// stored for the other, which the other doesn't run (see oneSided).
	pskAsIs
)

// planPSKs works out, in a network with preshared keys, which linked pairs
// share one after apply, and which need a new one. Keys are compared by the
// hashes nodes report; manual nodes are taken to have the keys their last
// export gave them.
func (s *Session) planPSKs(p *Plan, n *config.Network, sn *state.Network) {
	psks := map[pair]pskState{}
	p.psks[n.Name] = psks
	if !n.PSK {
		return
	}
	// Nodes report preshared keys only by their SHA-256. A node without
	// sha256sum reports none, which must not read as "no key": every apply
	// would make new ones for its pairs.
	hashless := map[string]bool{}
	for _, m := range n.Members {
		if f := p.facts[m.Name]; f != nil && !f.Have["sha256sum"] {
			hashless[m.Name] = true
			msg := fmt.Sprintf("%s: sha256sum is not installed (%s); network %s has preshared keys, which wglink compares by their hashes", m.Name, InstallHint(f.OS, "coreutils"), n.Name)
			if p.inNodeScope(m.Name) {
				p.problem("%s", msg)
			} else {
				p.warn("%s", msg)
			}
		}
	}
	for i, ma := range n.Members {
		for _, mb := range n.Members[i+1:] {
			a, b := ma.Name, mb.Name
			if !n.Linked(a, b) || s.manual(a) && s.manual(b) {
				continue // two devices can't be given a key
			}
			if s.manual(a) {
				a, b = b, a
			}
			fa, fb := p.pskFile(n, a, b), p.pskFile(n, b, a)
			st := pskNone
			switch {
			case hashless[a] || hashless[b]:
				// Their keys can't be compared. A member in --node stops
				// apply above; one outside isn't written. Each keeps the
				// key it has, unless one that's written has none.
				if !(p.applies(a) && !hashless[a] && fa == "" || p.applies(b) && !hashless[b] && fb == "") {
					st = pskKeep
				}
			case s.manual(b):
				if h := given(sn, b, a); h != "" && h == fa {
					st = pskKeep
				}
			case p.applies(a) && p.applies(b):
				st = pskNew
				if fa != "" && fa == fb && !p.rotating(a) && !p.rotating(b) {
					st = pskKeep
				}
			default:
				st = p.oneSided(n, a, b)
			}
			psks[pairOf(a, b)] = st
		}
	}
}

// oneSided works out the preshared key of a linked pair of nodes of which
// apply writes one member's config, or neither. The other goes on running
// the key its config has, so the one written must keep sharing that key
// (CF-15). It loads the key it has stored for the other only if that is
// the key its config has already, or the one the other's config has. apply
// stores a new key on one member of a pair, then on the other, then writes
// their configs, so one that stopped in between leaves a key stored on one
// side, or on both and loaded on neither; loading it on one side alone
// would part the two. Otherwise the one written keeps the key its config
// has (pskAsIs), or none if its config has none.
//
// The other's config can be checked only if the plan reached its node; one
// that wasn't reached is taken to run the key it ran before.
func (p *Plan) oneSided(n *config.Network, a, b string) pskState {
	w, o := a, b
	if !p.applies(w) {
		w, o = b, a
	}
	stored, other := p.pskFile(n, w, o), p.pskFile(n, o, w)
	reached := p.facts[o] != nil
	if !p.applies(w) {
		// Neither is written.
		if p.facts[w] != nil && reached && stored != other {
			p.warn("network %s: %s and %s have different preshared keys; apply both to replace them", n.Name, a, b)
		}
		return pskNone
	}
	has, runs := p.pskConf(n, w, o), p.pskConf(n, o, w)
	load := stored != "" && (stored == has || reached && stored == runs)
	switch {
	case stored != "" && !load:
		why := fmt.Sprintf("%s's config doesn't have it", o)
		if !reached {
			why = fmt.Sprintf("%s wasn't reached to tell whether its config has it", o)
		}
		keeps := fmt.Sprintf("%s keeps the one its config has until both are applied", w)
		if has == "" {
			keeps = fmt.Sprintf("%s runs without one until both are applied, as its config has none", w)
		}
		p.warn("network %s: %s doesn't load the preshared key it has stored for %s, since %s, as when an apply stopped between storing a new key and loading it on both, or the key file was changed by hand; %s",
			n.Name, w, o, why, keeps)
	case reached && stored != other:
		p.warn("network %s: %s and %s have different preshared keys; apply both to replace them", n.Name, a, b)
	}
	switch {
	case load:
		return pskKeep
	case has != "":
		return pskAsIs
	}
	return pskNone
}

// keptPSKs lists, in name order, the peers whose preshared key member's
// config keeps as it is (pskAsIs) in network.
func (p *Plan) keptPSKs(network, member string) []string {
	var out []string
	for pr, st := range p.psks[network] {
		for i, name := range pr {
			if st == pskAsIs && name == member {
				out = append(out, pr[1-i])
			}
		}
	}
	slices.Sort(out)
	return out
}

// given is the hash of the preshared key a manual node's last export gave
// it for peer.
func given(sn *state.Network, member, peer string) string {
	if sn == nil || sn.Members[member] == nil {
		return ""
	}
	return sn.Members[member].PSKs[peer]
}

// pskFile is the hash of the preshared key member has stored for peer.
func (p *Plan) pskFile(n *config.Network, member, peer string) string {
	if f := p.facts[member]; f != nil {
		if i := f.Ifaces[n.IfaceName()]; i != nil {
			return i.PSKFile[peer]
		}
	}
	return ""
}

// pskConf is the hash of the preshared key member's config has for peer.
func (p *Plan) pskConf(n *config.Network, member, peer string) string {
	if f := p.facts[member]; f != nil {
		if i := f.Ifaces[n.IfaceName()]; i != nil {
			return i.PSKConf[peer]
		}
	}
	return ""
}

// pskOn reports whether member's config has a preshared key for peer. A
// manual node gets one for each peer wglink can reach when it's exported.
func (s *Session) pskOn(p *Plan, n *config.Network, member, peer string) bool {
	switch {
	case !n.PSK || s.manual(member) && s.manual(peer):
		return false
	case s.manual(member):
		return true
	}
	return p.psks[n.Name][pairOf(member, peer)] != pskNone
}

// pskReasons explains a member's preshared key changes: new keys, and keys
// stored since its config was written.
func (s *Session) pskReasons(p *Plan, n *config.Network, member string, iface *node.Iface) []string {
	var fresh, load []string
	for _, peer := range n.Members {
		switch p.psks[n.Name][pairOf(member, peer.Name)] {
		case pskNew:
			fresh = append(fresh, peer.Name)
		case pskKeep:
			if c := iface.PSKConf[peer.Name]; c != "" && c != iface.PSKFile[peer.Name] {
				load = append(load, peer.Name)
			}
		}
	}
	var why []string
	if len(fresh) > 0 {
		why = append(why, fmt.Sprintf("new preshared %s with %s", Plural(len(fresh), "key", "keys"), andList(fresh)))
	}
	if len(load) > 0 {
		why = append(why, fmt.Sprintf("load the preshared %s for %s", Plural(len(load), "key", "keys"), andList(load)))
	}
	return why
}

// andList joins names as "a, b and c".
func andList(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// changedPSKs lists the peers whose preshared key for a manual node is no
// longer the one its last export gave it. A peer without sha256sum, which
// can't say, isn't listed; planPSKs reports it.
func (s *Session) changedPSKs(p *Plan, n *config.Network, member string, sm *state.Member) []string {
	var out []string
	for _, peer := range n.Members {
		h := sm.PSKs[peer.Name]
		if f := p.facts[peer.Name]; h != "" && f != nil && f.Have["sha256sum"] && p.pskFile(n, peer.Name, member) != h {
			out = append(out, peer.Name)
		}
	}
	return out
}

// storePSKs makes the new preshared keys a plan calls for and stores each
// on both members of its pair, before any config refers to it.
func (s *Session) storePSKs(ctx context.Context, p *Plan, np *NetPlan, logf Logf) error {
	var pairs []pair
	for pr, st := range p.psks[np.Name] {
		if st == pskNew {
			pairs = append(pairs, pr)
		}
	}
	slices.SortFunc(pairs, func(a, b pair) int { return strings.Compare(a[0]+" "+a[1], b[0]+" "+b[1]) })
	give := map[string]map[string]string{}
	for _, pr := range pairs {
		key, err := wgconf.GeneratePSK()
		if err != nil {
			return err
		}
		for i, name := range pr {
			if give[name] == nil {
				give[name] = map[string]string{}
			}
			give[name][pr[1-i]] = key
		}
	}
	for _, name := range slices.Sorted(maps.Keys(give)) {
		nd, err := s.Node(name)
		if err != nil {
			return err
		}
		if err := s.timed(ctx, func(ctx context.Context) error { return nd.SetPSKs(ctx, np.Iface, give[name]) }); err != nil {
			return fmt.Errorf("storing preshared keys on %s: %w", name, err)
		}
		logf("%s: stored %d new preshared %s for %s", name, len(give[name]), Plural(len(give[name]), "key", "keys"), np.Iface)
	}
	return nil
}
