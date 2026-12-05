package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/config"
	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/state"
	"github.com/gureetk/wglink/internal/wgconf"
)

// Tests for CF-01: public keys from probes, the state file and peers'
// configs must pass one strict validator before they reach a peer's config
// or the state file, and two members with one key are a problem.
//
// The checks look for the injected value itself in what wglink wrote, not
// at what wgconf.ValidKey thinks of it, so that they don't depend on the
// function they test. Each table of bad keys has one that
// lax decoding takes and wg refuses. The fakes' own keys ("pub000…1A=")
// are canonical, as wg's are.

// lab3 is a network of all three fakes.
const lab3 = base + "  lab: {members: [pve1, nas, pi]}\n"

// A real, canonically encoded public key that no fake has: "a fresh key"
// a lying node holds the private half of.
const freshKey = "q3F4sTqKG6c4kBxD7l6ZXpXwFfXoXJpPq2mWm3c1yE0="

// nonCanonical is freshKey with the last character's unused bits set:
// Go's lax base64 decoder gives the same 32 bytes, and wg refuses it ("Key
// is not the correct length or format").
const nonCanonical = "q3F4sTqKG6c4kBxD7l6ZXpXwFfXoXJpPq2mWm3c1yE1="

// trace is the part of an injected value that shows it was taken: its
// first line's first 40 characters, which survive trimming and truncation.
func trace(bad string) string {
	bad, _, _ = strings.Cut(bad, "\n")
	bad = strings.TrimSpace(bad)
	if len(bad) > 40 {
		return bad[:40]
	}
	return bad
}

// lying is a node whose scripts report pub as the interface's public key.
type lying struct {
	runner.Runner
	pub string
}

func (r lying) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	out, err := r.Runner.Run(ctx, argv, stdin)
	lines := strings.SplitAfter(string(out), "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "@pub ") {
			lines[i] = "@pub " + r.pub + "\n"
		}
	}
	return []byte(strings.Join(lines, "")), err
}

// lyingSession is session with node liar reporting pub as its key.
func (l *lab) lyingSession(yaml, liar, pub string) *Session {
	l.t.Helper()
	s := l.session(yaml)
	s.newRunner = func(n *config.Node) (runner.Runner, error) {
		r := l.fakes[n.Name].Runner()
		if n.Name == liar {
			return lying{r, pub}, nil
		}
		return r, nil
	}
	return s
}

// tryApply plans and applies unless the plan has problems, which it
// returns. An apply error counts as refusing, so it isn't reported;
// callers check what was written.
func tryApply(t testing.TB, s *Session, opts Options) (applied bool, problems []string) {
	t.Helper()
	p, err := s.Plan(ctx, opts)
	if err != nil {
		return false, []string{err.Error()}
	}
	if len(p.Problems) > 0 {
		return false, p.Problems
	}
	return s.Apply(ctx, p, func(string, ...any) {}) == nil, nil
}

var publicKeyLine = regexp.MustCompile(`(?m)^PublicKey = (.*)$`)

// peerKeys returns the value of every PublicKey line in a config, with any
// carriage return left on.
func peerKeys(conf string) []string {
	var out []string
	for _, m := range publicKeyLine.FindAllStringSubmatch(conf, -1) {
		out = append(out, m[1])
	}
	return out
}

// stateKeys reads the members' keys from the state file as saved, without
// state.Load, which may refuse them once Stage 1 is done.
func stateKeys(t testing.TB, dir string) map[string]map[string]string {
	t.Helper()
	var st struct {
		Networks map[string]*struct {
			Members map[string]*struct {
				PubKey string `json:"pubkey"`
			} `json:"members"`
		} `json:"networks"`
	}
	b, err := os.ReadFile(filepath.Join(dir, state.FileName))
	if err != nil || json.Unmarshal(b, &st) != nil {
		return nil
	}
	out := map[string]map[string]string{}
	for name, n := range st.Networks {
		out[name] = map[string]string{}
		if n == nil {
			continue
		}
		for member, m := range n.Members {
			if m != nil {
				out[name][member] = m.PubKey
			}
		}
	}
	return out
}

// public is a node's wg-lab config without its private key, for messages.
func (l *lab) public(node string) string {
	return string(wgconf.Public([]byte(l.conf(node, "wg-lab"))))
}

// checkConfigs fails if a node's config has the injected key bad.
func checkConfigs(t testing.TB, l *lab, bad string, nodes ...string) {
	t.Helper()
	for _, n := range nodes {
		for _, k := range peerKeys(l.conf(n, "wg-lab")) {
			if strings.Contains(k, trace(bad)) {
				t.Errorf("%s's config has PublicKey = %q", n, k)
			}
		}
	}
}

// checkState fails if the state file has the injected key bad.
func checkState(t testing.TB, l *lab, bad string) {
	t.Helper()
	for member, k := range stateKeys(t, l.dir)["lab"] {
		if strings.Contains(k, trace(bad)) {
			t.Errorf("the state file has %s's key as %q", member, k)
		}
	}
}

// TestHostileProbedKey: nas answers the probe with a key that isn't one.
// The plan must refuse, naming nas and the network, and nothing of it may
// reach its peers' configs or the state file.
func TestHostileProbedKey(t *testing.T) {
	for name, bad := range map[string]string{
		"not a key":     "not-a-key",
		"trailing CR":   freshKey + "\r",
		"43 characters": freshKey[:43],
		"non-canonical": nonCanonical,
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas", "pi")
			l.apply(lab3, Options{})
			applied, problems := tryApply(t, l.lyingSession(lab3, "nas", bad), Options{})
			if applied || !slices.ContainsFunc(problems, namesAll("network lab", "nas", "valid WireGuard key")) {
				t.Errorf("want a plan problem naming network lab and nas, got applied=%v, problems %q", applied, problems)
			}
			checkConfigs(t, l, bad, "pve1", "pi")
			checkState(t, l, bad)
		})
	}
}

// duplicates lists keys that appear on more than one PublicKey line.
func duplicates(conf string) []string {
	seen := map[string]int{}
	var out []string
	for _, k := range peerKeys(conf) {
		if seen[k]++; seen[k] == 2 {
			out = append(out, k)
		}
	}
	return out
}

// TestDuplicateKeys: nas reports pve1's valid key as its own. Every other
// member would then have two peers with one key, so one of them silently
// loses its tunnel (Stage 0.2, item 3), and pve1 would list its own key as
// a peer's. The plan must refuse, naming both.
func TestDuplicateKeys(t *testing.T) {
	check := func(t *testing.T, l *lab, pve1Key string, applied bool, problems []string) {
		t.Helper()
		if applied || !slices.ContainsFunc(problems, namesAll("network lab", "nas", "pve1", "same public key")) {
			t.Errorf("want a plan problem naming nas and pve1, got applied=%v, problems %q", applied, problems)
		}
		if d := duplicates(l.conf("pi", "wg-lab")); len(d) > 0 {
			t.Errorf("pi has two peers with key %s:\n%s", d[0], l.public("pi"))
		}
		if strings.Contains(l.conf("pve1", "wg-lab"), "PublicKey = "+pve1Key) {
			t.Errorf("pve1 lists its own key as a peer's:\n%s", l.public("pve1"))
		}
	}
	t.Run("from a probe", func(t *testing.T) {
		l := newLab(t, "pve1", "nas", "pi")
		l.apply(lab3, Options{})
		pve1Key := stateKeys(t, l.dir)["lab"]["pve1"]
		applied, problems := tryApply(t, l.lyingSession(lab3, "nas", pve1Key), Options{})
		check(t, l, pve1Key, applied, problems)
	})
	t.Run("from the state file", func(t *testing.T) {
		l := newLab(t, "pve1", "nas", "pi")
		l.apply(lab3, Options{})
		st, err := state.Load(l.dir)
		if err != nil {
			t.Fatal(err)
		}
		pve1Key := st.Networks["lab"].Members["pve1"].PubKey
		st.Networks["lab"].Members["nas"].PubKey = pve1Key
		if err := st.Save(l.dir); err != nil {
			t.Fatal(err)
		}
		// nas is unreachable, so its key comes from the state file.
		l.fakes["nas"].Fail("ssh: connect to host nas port 22: Connection refused")
		applied, problems := tryApply(t, l.session(lab3), Options{Nodes: []string{"pve1", "pi"}})
		check(t, l, pve1Key, applied, problems)
	})
	t.Run("from a new key", func(t *testing.T) {
		// pi is new, and its key script reports pve1's key: apply stops
		// before any config uses it.
		l := newLab(t, "pve1", "nas", "pi")
		l.apply(labNet, Options{})
		pve1Key := stateKeys(t, l.dir)["lab"]["pve1"]
		s := l.lyingSession(lab3, "pi", pve1Key)
		p, err := s.Plan(ctx, Options{})
		if err != nil || len(p.Problems) > 0 {
			t.Fatalf("plan: %v %q", err, p.Problems)
		}
		err = s.Apply(ctx, p, func(string, ...any) {})
		if err == nil || !namesAll("pi", "pve1", "same public key")(err.Error()) {
			t.Errorf("apply: %v", err)
		}
		if got := stateKeys(t, l.dir)["lab"]["pi"]; got != "" {
			t.Errorf("the state file has pi's key as %s", got)
		}
		for _, n := range []string{"pve1", "nas"} {
			if d := duplicates(l.conf(n, "wg-lab")); len(d) > 0 || strings.Contains(l.conf(n, "wg-lab"), "# pi\n") {
				t.Errorf("%s's config has pi:\n%s", n, l.public(n))
			}
		}
	})
}

// TestHostileStateKey: someone who can change wglink.state.json stores a
// bad key for nas, such as a multi-line one whose second [Interface] has a
// PostUp that wg-quick would run as root on the next start. nas is
// unreachable and left out with --node, so its key would come from the
// file. Loading the file must fail, naming the network and member.
func TestHostileStateKey(t *testing.T) {
	for name, bad := range map[string]string{
		"multi-line":    freshKey + "\n\n[Interface]\nPostUp = touch /tmp/wglink-cf01",
		"not a key":     "not-a-key",
		"non-canonical": nonCanonical,
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas", "pi")
			l.apply(lab3, Options{})
			st, err := state.Load(l.dir)
			if err != nil {
				t.Fatal(err)
			}
			st.Networks["lab"].Members["nas"].PubKey = bad
			// state.Save refuses to write it.
			saveUnchecked(t, l.dir, st)
			l.fakes["nas"].Fail("ssh: connect to host nas port 22: Connection refused")
			_, err = state.Load(l.dir)
			if err == nil || !strings.Contains(err.Error(), "network lab, member nas") {
				t.Fatalf("Load: %v", err)
			}
			// Nothing reached pve1, since nothing can run without the state.
			checkConfigs(t, l, bad, "pve1")
		})
	}
}

// TestRebuildTrustsPeers: "state rebuild" while nas is unreachable takes
// nas's key from the first peer config that names it. pi lies, and a later
// "apply --node pve1" makes pve1 trust pi's key for nas's address: pi can
// then receive nas's traffic and send as nas (Stage 0.2, item 3).
//
// The rule Stage 1 implements (decision 5b, reused for CF-08 in Stage 3):
// a key for an unreachable member is taken from peers only when every
// reachable peer that names the member gives the same, valid key.
// Otherwise rebuild records no key for that member and reports a problem
// naming the member and the peers that disagree. Here pve1 and pi disagree
// about nas, so rebuild must record no key for nas, and say so naming nas,
// pi and pve1, as an error or in what it returns.
func TestRebuildTrustsPeers(t *testing.T) {
	for _, c := range []struct {
		name string
		key  func(keys map[string]string) string // the key pi gives for nas
	}{
		{"a fresh key", func(map[string]string) string { return freshKey }},
		{"pi's own key", func(keys map[string]string) string { return keys["pi"] }},
		{"an invalid key", func(map[string]string) string { return nonCanonical }},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas", "pi")
			l.apply(lab3, Options{})
			keys := stateKeys(t, l.dir)["lab"]
			lie := c.key(keys)
			// pi's config now names nas with the lie, and pi sorts
			// before pve1, so rebuild reads it first.
			conf := l.conf("pi", "wg-lab")
			edited := strings.Replace(conf, "# nas\nPublicKey = "+keys["nas"], "# nas\nPublicKey = "+lie, 1)
			if edited == conf {
				t.Fatalf("pi's config doesn't name nas:\n%s", l.public("pi"))
			}
			l.fakes["pi"].WriteFile("wg-lab.conf", edited)
			l.fakes["nas"].Fail("ssh: connect to host nas port 22: Connection refused")
			os.Remove(filepath.Join(l.dir, state.FileName))
			rebuilt, err := l.session(lab3).Rebuild(ctx, nil)
			var report []string
			if err != nil {
				report = append(report, err.Error())
			}
			for _, r := range rebuilt {
				report = append(report, r.Notes...)
				report = append(report, r.Problems...)
				for _, m := range r.Members {
					report = append(report, m.Node+": "+m.From)
				}
			}
			if !slices.ContainsFunc(report, namesAll("nas", "pi", "pve1")) {
				t.Errorf("rebuild didn't report that pi and pve1 disagree about nas's key: %q", report)
			}
			if got := stateKeys(t, l.dir)["lab"]["nas"]; got != "" {
				t.Errorf("rebuild recorded %s as nas's key, which pi and pve1 disagree about", got)
			}
			tryApply(t, l.session(lab3), Options{Nodes: []string{"pve1"}})
			got := l.conf("pve1", "wg-lab")
			if n := strings.Count(got, "PublicKey = "+lie); n != map[string]int{"a fresh key": 0, "pi's own key": 1, "an invalid key": 0}[c.name] {
				t.Errorf("pve1 took pi's word for nas's key (%d peers with %s):\n%s", n, lie, l.public("pve1"))
			}
		})
	}
}

// TestRebuildKeyFromPeers: with nas unreachable, rebuild takes its key from
// pi's and pve1's configs only because they agree, and says so; and it
// never takes a key from peers that another member has as its own.
func TestRebuildKeyFromPeers(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(lab3, Options{})
	keys := stateKeys(t, l.dir)["lab"]
	l.fakes["nas"].Fail("ssh: connect to host nas port 22: Connection refused")
	os.Remove(filepath.Join(l.dir, state.FileName))
	rebuilt, err := l.session(lab3).Rebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := rebuilt[0].Members[1]
	if m.Node != "nas" || !m.KeyFromPeers || m.From != "its peers' configs, key too (unreachable)" || len(rebuilt[0].Problems) > 0 {
		t.Errorf("nas = %+v, problems %q", m, rebuilt[0].Problems)
	}
	if got := stateKeys(t, l.dir)["lab"]["nas"]; got != keys["nas"] {
		t.Errorf("nas's key = %q, want %q", got, keys["nas"])
	}

	// Both peers agree that nas has pi's key.
	for _, n := range []string{"pi", "pve1"} {
		conf := l.conf(n, "wg-lab")
		l.fakes[n].WriteFile("wg-lab.conf", strings.Replace(conf, "# nas\nPublicKey = "+keys["nas"], "# nas\nPublicKey = "+keys["pi"], 1))
	}
	// Without the state file again: with it, nas would keep the record the
	// first rebuild made (TestRebuildKeepsRecords).
	os.Remove(filepath.Join(l.dir, state.FileName))
	rebuilt, err = l.session(lab3).Rebuild(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m := rebuilt[0].Members[1]; m.KeyFromPeers || !slices.ContainsFunc(rebuilt[0].Problems, namesAll("nas", "pi", "same public key")) {
		t.Errorf("nas = %+v, problems %q", m, rebuilt[0].Problems)
	}
	if got := stateKeys(t, l.dir)["lab"]["nas"]; got != "" {
		t.Errorf("nas's key = %q, want none", got)
	}
}

// namesAll matches text that names every one of the nodes, as words.
func namesAll(nodes ...string) func(string) bool {
	return func(text string) bool {
		for _, n := range nodes {
			if !regexp.MustCompile(`\b` + regexp.QuoteMeta(n) + `\b`).MatchString(text) {
				return false
			}
		}
		return true
	}
}

// TestKeyProblemsOutsideNodeScope: a member left out with --node still has
// its key in every written peer's config, so a bad or shared key it
// reports stops the plan too.
func TestKeyProblemsOutsideNodeScope(t *testing.T) {
	for name, lie := range map[string]func(keys map[string]string) string{
		"invalid":    func(map[string]string) string { return nonCanonical },
		"pve1's key": func(keys map[string]string) string { return keys["pve1"] },
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas", "pi")
			l.apply(lab3, Options{})
			keys := stateKeys(t, l.dir)["lab"]
			applied, problems := tryApply(t, l.lyingSession(lab3, "nas", lie(keys)), Options{Nodes: []string{"pi"}})
			if applied || !slices.ContainsFunc(problems, namesAll("network lab", "nas")) {
				t.Errorf("want a plan problem naming nas, got applied=%v, problems %q", applied, problems)
			}
		})
	}
}

// TestExportRefusesKeyProblems: export works from the plan, so it refuses
// to give a device a config while members' keys are in doubt.
func TestExportRefusesKeyProblems(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	keyed := withPhone(phoneKey, "pve1, nas, phone")
	l.apply(keyed, Options{})
	keys := stateKeys(t, l.dir)["lab"]
	before, _ := os.ReadFile(filepath.Join(l.dir, state.FileName))
	ex, err := l.lyingSession(keyed, "nas", keys["pve1"]).Export(ctx, "lab", "phone", taken)
	if err == nil || ex == nil || ex.Plan == nil || !slices.ContainsFunc(ex.Plan.Problems, namesAll("nas", "pve1", "same public key")) {
		t.Fatalf("export: %v", err)
	}
	if ex.Config != nil {
		t.Errorf("export made a config:\n%s", ex.Config)
	}
	if after, _ := os.ReadFile(filepath.Join(l.dir, state.FileName)); string(after) != string(before) {
		t.Errorf("export changed the state file:\n%s", after)
	}
	// A device that has the same key as a member is refused too.
	if _, err := l.lyingSession(keyed, "nas", phoneKey).Export(ctx, "lab", "phone", taken); err == nil {
		t.Error("export with nas reporting phone's key went ahead")
	}
}
