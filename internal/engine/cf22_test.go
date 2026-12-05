package engine

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/wgconf"
)

// CF-22: what plan said of an interface's private key when it is gone or
// damaged, and what --adopt does with a key that is there (D4).

// keyLine returns the PrivateKey line of member's config for lab, which
// must have one.
func (l *lab) keyLine(member string) string {
	l.t.Helper()
	for _, line := range strings.Split(l.conf(member, "wg-lab"), "\n") {
		if strings.HasPrefix(line, "PrivateKey = ") {
			return line
		}
	}
	l.t.Fatalf("%s's config has no key:\n%s", member, l.conf(member, "wg-lab"))
	return ""
}

// editConf replaces old with new in member's config for lab.
func (l *lab) editConf(member, old, new string) {
	l.t.Helper()
	conf := l.conf(member, "wg-lab")
	if !strings.Contains(conf, old) {
		l.t.Fatalf("%s's config has no %q:\n%s", member, old, conf)
	}
	l.fakes[member].WriteFile("wg-lab.conf", strings.Replace(conf, old, new, 1))
}

// runs makes member's running interface for lab keep the key it has now,
// as a real one does when its config is edited; the fake's otherwise reads
// the config.
func (l *lab) runs(member string) {
	l.t.Helper()
	priv := l.keyFile(member)
	l.fakes[member].WriteStub("dump.wg-lab", priv+"\t"+"pub0"+strings.TrimPrefix(priv, "priv")+"\t51820\toff\n")
}

// keyFile returns member's private key for lab, as its key file has it.
func (l *lab) keyFile(member string) string {
	b, _ := os.ReadFile(filepath.Join(l.fakes[member].Dir, "wg-lab.key"))
	return strings.TrimSpace(string(b))
}

// A config's private key line is taken out or damaged by hand. The text
// plan compares leaves the key out, so before, plan said everything was up
// to date, and the interface failed at its next start.
func TestConfigKeyGoneOrDamaged(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(line string) string
		reason string
	}{
		{"taken out", func(string) string { return "" }, "put back the private key its config lacks"},
		{"damaged", func(string) string { return "PrivateKey = not-a-key\n" }, "replace a private key in its config that wg can't read"},
		{"cut short", func(line string) string { return line[:len(line)-6] + "\n" }, "replace a private key in its config that wg can't read"},
		{"left empty", func(string) string { return "PrivateKey = \n" }, "replace a private key in its config that wg can't read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas")
			l.apply(labNet, Options{})
			line := l.keyLine("nas")
			l.runs("nas")
			l.editConf("nas", line+"\n", tc.edit(line))
			_, p := l.plan(labNet, Options{})
			m := members(p, "lab")
			if len(p.Problems) > 0 || m["nas"].Action != Live || !slices.Equal(m["nas"].Reasons, []string{tc.reason}) || m["pve1"].Action != Keep {
				t.Fatalf("plan:\n%s", render(p))
			}
			if text := render(p); strings.Contains(text, "not-a-key") || strings.Contains(text, strings.TrimPrefix(line, "PrivateKey = ")) {
				t.Errorf("the plan shows a key:\n%s", text)
			}
			l.apply(labNet, Options{})
			if got := l.keyLine("nas"); got != line || l.keyFile("nas") != strings.TrimPrefix(line, "PrivateKey = ") {
				t.Errorf("after apply, nas's config has %q, want %q", got, line)
			}
			if _, p := l.plan(labNet, Options{}); !p.Empty() || len(p.Warnings) > 0 {
				t.Errorf("after apply:\n%s", render(p))
			}
		})
	}
}

// A key line written another way than wglink's, which wg reads all the
// same, isn't taken for a damaged one: plan shows the hand edit as one,
// and nothing about the key. The probe hides such a line, so it can be any
// setting of wg-quick's, which only a restart undoes (CF-23).
func TestConfigKeyWrittenAnotherWay(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	line := l.keyLine("nas")
	l.editConf("nas", line+"\n", strings.ReplaceAll(line, " ", "")+" # by hand\n")
	_, p := l.plan(labNet, Options{})
	if m := members(p, "lab"); m["nas"].Action != Restart || !slices.Equal(m["nas"].Reasons, []string{"edited on the node since the last apply", "settings in [Interface] that wglink doesn't write"}) {
		t.Errorf("plan:\n%s", render(p))
	}
}

// The key file is gone while the state file records the member's key, as
// after /etc/wireguard was cleaned out by hand. apply makes a new key pair;
// before, the plan said only "new key", as for a member that never had one.
func TestKeyFileGoneWhileStateRecordsAKey(t *testing.T) {
	for _, withConf := range []bool{true, false} {
		name := map[bool]string{true: "config still there", false: "config gone too"}[withConf]
		t.Run(name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas")
			l.apply(labNet, Options{})
			old := l.recordedKey("nas")
			os.Remove(filepath.Join(l.fakes["nas"].Dir, "wg-lab.key"))
			if !withConf {
				// As after a reboot.
				os.Remove(filepath.Join(l.fakes["nas"].Dir, "wg-lab.conf"))
				l.fakes["nas"].SetDown("wg-lab")
			}
			_, p := l.plan(labNet, Options{})
			m := members(p, "lab")
			if len(p.Problems) > 0 || !m["nas"].NewKey || !slices.Contains(m["nas"].Reasons, "new key, as its key file is gone") || slices.Contains(m["nas"].Reasons, "new key") {
				t.Errorf("plan:\n%s", render(p))
			}
			if !said(p.Warnings, "network lab: nas's key file for wg-lab is gone, though the state file records its key", "apply makes a new key pair there") {
				t.Errorf("warnings: %q", p.Warnings)
			}
			l.apply(labNet, Options{})
			if now := l.recordedKey("nas"); now == old || !strings.Contains(l.conf("pve1", "wg-lab"), "PublicKey = "+now) {
				t.Errorf("nas's key %s (was %s); pve1's config:\n%s", now, old, l.conf("pve1", "wg-lab"))
			}
			if _, p := l.plan(labNet, Options{}); !p.Empty() || len(p.Warnings) > 0 {
				t.Errorf("after apply:\n%s", render(p))
			}
		})
	}
}

// A member that never had a key, and one that gets a new interface name,
// get "new key" as before, without the warning.
func TestNewKeyWithoutALostOne(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	l.apply(labNet, Options{})
	joined := base + "  lab: {members: [pve1, nas, pi]}\n"
	_, p := l.plan(joined, Options{})
	if m := members(p, "lab"); !slices.Contains(m["pi"].Reasons, "new key") || len(p.Warnings) > 0 {
		t.Errorf("a member joins:\n%s", render(p))
	}
	renamed := base + "  lab: {iface: wg-x, members: [pve1, nas]}\n"
	_, p = l.plan(renamed, Options{})
	if said(p.Warnings, "is gone") || strings.Contains(render(p), "key file is gone") {
		t.Errorf("a rename:\n%s", render(p))
	}
	// The rename reaches nas later: its key is recorded under the old name.
	l.apply(renamed, Options{Nodes: []string{"pve1"}})
	_, p = l.plan(renamed, Options{})
	if m := members(p, "lab"); !m["nas"].NewKey || said(p.Warnings, "is gone") || strings.Contains(render(p), "key file is gone") {
		t.Errorf("the rename reaches nas:\n%s", render(p))
	}
}

// The state file records a key for the network's interface under another
// name, and that interface is gone from the node: the new name's key file
// was never there.
func TestNewKeyForANewNameWhoseOldInterfaceIsGone(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	for _, name := range []string{"wg-lab.conf", "wg-lab.key"} {
		os.Remove(filepath.Join(l.fakes["nas"].Dir, name))
	}
	l.fakes["nas"].SetDown("wg-lab")
	_, p := l.plan(base+"  lab: {iface: wg-x, members: [pve1, nas]}\n", Options{})
	if m := members(p, "lab"); !slices.Contains(m["nas"].Reasons, "new key") || said(p.Warnings, "is gone") {
		t.Errorf("plan:\n%s", render(p))
	}
}

// A member the state file records without a key, as "state rebuild" does
// when its peers disagree about it, has no key of the state file's to lose.
func TestNewKeyForAMemberRecordedWithoutOne(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	st := l.loadState()
	st.Networks["lab"].Members["nas"].PubKey = ""
	if err := st.Save(l.dir); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(l.fakes["nas"].Dir, "wg-lab.key"))
	_, p := l.plan(labNet, Options{})
	if m := members(p, "lab"); !slices.Contains(m["nas"].Reasons, "new key") || said(p.Warnings, "is gone") {
		t.Errorf("plan:\n%s", render(p))
	}
}

// D4: --adopt gives the interface a new key, also when a key file is there
// already. Before, apply used that file, which may be someone else's.
func TestAdoptGivesANewKey(t *testing.T) {
	const theirs = "priv00000000000000000000000000000000000555A="
	for _, tc := range []struct {
		name   string
		setup  func(l *lab)
		reason string
	}{
		{"a config wglink didn't write", func(l *lab) {
			l.fakes["nas"].WriteFile("wg-lab.conf", "[Interface]\nPrivateKey = "+theirs+"\nListenPort = 1\n")
		}, "replace a config wglink didn't write"},
		{"a running interface without a config", func(l *lab) {
			l.fakes["nas"].SetUp("wg-lab", false)
		}, "replace a running interface that has no config from wglink"},
		{"another inventory's config", func(l *lab) {
			other := l.otherInventory()
			other.apply(labNet, Options{})
			os.Remove(filepath.Join(l.fakes["pve1"].Dir, "wg-lab.conf"))
			os.Remove(filepath.Join(l.fakes["pve1"].Dir, "wg-lab.key"))
			l.fakes["pve1"].SetDown("wg-lab")
		}, "take over a config this inventory has no record of"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t, "pve1", "nas")
			tc.setup(l)
			if l.keyFile("nas") == "" {
				l.fakes["nas"].WriteFile("wg-lab.key", theirs+"\n")
			}
			before := l.keyFile("nas")
			_, p := l.plan(labNet, Options{Adopt: true})
			m := members(p, "lab")
			if len(p.Problems) > 0 || !m["nas"].NewKey || !slices.Contains(m["nas"].Reasons, tc.reason) || !slices.Contains(m["nas"].Reasons, "new key, as --adopt always makes one") {
				t.Errorf("plan:\n%s", render(p))
			}
			log := l.apply(labNet, Options{Adopt: true})
			after := l.keyFile("nas")
			if after == before || !wgconf.ValidKey(l.recordedKey("nas")) || !slices.Contains(log, "nas: made a new key for wg-lab") {
				t.Errorf("nas's key file %q, before %q; log %q", after, before, log)
			}
			if !strings.Contains(l.conf("nas", "wg-lab"), "PrivateKey = "+after+"\n") || !strings.Contains(l.conf("pve1", "wg-lab"), "PublicKey = "+l.recordedKey("nas")+"\n") {
				t.Errorf("configs:\n%s\n%s", l.conf("nas", "wg-lab"), l.conf("pve1", "wg-lab"))
			}
			if _, p := l.plan(labNet, Options{}); !p.Empty() || len(p.Problems) > 0 {
				t.Errorf("after adopting:\n%s", render(p))
			}
		})
	}
}

// Without --adopt, or on a config this inventory records, a key file stays.
func TestAdoptKeepsTheKeyOfWhatItDoesntAdopt(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	before := l.keyFile("nas")
	_, p := l.plan(labNet, Options{Adopt: true})
	if !p.Empty() || members(p, "lab")["nas"].NewKey {
		t.Errorf("plan with --adopt:\n%s", render(p))
	}
	mtu := base + "  lab: {mtu: 1380, members: [pve1, nas]}\n"
	l.apply(mtu, Options{Adopt: true})
	if l.keyFile("nas") != before {
		t.Errorf("nas's key changed")
	}
}

// --adopt with --node: a member outside --node isn't applied, so it isn't
// taken over and keeps its key, though its config is one --adopt would
// take over. Were it given a new key, the member applied would plan
// "remove peer nas" and cut the tunnel to it (the Stage 4 sign-off's S09).
func TestAdoptOutsideNodeLeavesAMemberItsKey(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	nasPub := l.recordedKey("nas")
	l.fakes["nas"].WriteFile("wg-lab.conf", "[Interface]\nPrivateKey = "+l.keyFile("nas")+"\nListenPort = 51820\n")
	mtu := base + "  lab: {mtu: 1380, members: [pve1, nas]}\n"
	opts := Options{Adopt: true, Nodes: []string{"pve1"}}
	_, p := l.plan(mtu, opts)
	if m := members(p, "lab"); m["nas"].NewKey || m["nas"].Rotate || strings.Contains(reasons(m["pve1"]), "remove peer nas") {
		t.Errorf("plan --adopt --node pve1:\n%s", render(p))
	}
	l.apply(mtu, opts)
	if !strings.Contains(l.conf("pve1", "wg-lab"), "PublicKey = "+nasPub+"\n") {
		t.Errorf("pve1's config lost nas:\n%s", l.conf("pve1", "wg-lab"))
	}
}

// --adopt on a plain create: a member whose config was deleted and whose
// interface is down has nothing to take over, so it keeps the key file
// that is there (the Stage 4 sign-off's S10).
func TestAdoptLeavesAPlainCreateItsKey(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	before := l.keyFile("nas")
	os.Remove(filepath.Join(l.fakes["nas"].Dir, "wg-lab.conf"))
	l.fakes["nas"].SetDown("wg-lab")
	_, p := l.plan(labNet, Options{Adopt: true})
	if m := members(p, "lab")["nas"]; m.NewKey || m.Rotate || strings.Contains(reasons(m), "--adopt") {
		t.Errorf("plan --adopt:\n%s", render(p))
	}
	l.apply(labNet, Options{Adopt: true})
	if l.keyFile("nas") != before {
		t.Errorf("nas's key file changed")
	}
}

// A key file that is there but that wg can't read, as after a hand edit,
// isn't "gone": the probe sends "@pub" with nothing after it, where for a
// file that is gone it sends no "@pub" line, so nothing new leaves the
// node. key.sh keeps a key file that isn't empty, so apply would stop
// there; the plan says so first, as a problem, and a rotation replaces it.
// Before, the plan said "new key, as its key file is gone" and warned that
// apply makes a new key pair, and apply then stopped at key.sh.
func TestDamagedKeyFile(t *testing.T) {
	for _, damage := range []string{"not a key\n", "a key and more"} {
		t.Run(damage, func(t *testing.T) {
			l := newLab(t, "pve1", "nas")
			l.apply(labNet, Options{})
			old := l.recordedKey("nas")
			text := damage
			if damage == "a key and more" {
				text = l.keyFile("nas") + " and more\n"
			}
			l.fakes["nas"].WriteFile("wg-lab.key", text)

			_, p := l.plan(labNet, Options{})
			problems := strings.Join(p.Problems, "\n")
			if !strings.Contains(problems, "nas: its key file for wg-lab is there, but wg can't read a key from it") || !strings.Contains(problems, `"wglink rotate lab nas"`) {
				t.Errorf("problems:\n%s", problems)
			}
			if r := reasons(members(p, "lab")["nas"]); strings.Contains(r, "gone") || strings.Contains(strings.Join(p.Warnings, "\n"), "is gone") {
				t.Errorf("a damaged key file reads as a gone one:\n%s", render(p))
			}
			// Outside --node, nothing is said: nas isn't applied.
			if _, p := l.plan(labNet, Options{Nodes: []string{"pve1"}}); len(p.Problems) > 0 {
				t.Errorf("plan --node pve1:\n%s", render(p))
			}

			// A rotation replaces it, and its peer takes the new key.
			l.apply(labNet, Options{Rotate: []string{"nas"}})
			now := l.recordedKey("nas")
			if now == old || now == "" || !strings.Contains(l.conf("pve1", "wg-lab"), "PublicKey = "+now+"\n") {
				t.Errorf("after rotate, nas's recorded key changed: %v; pve1 has it: %v", now != old, strings.Contains(l.conf("pve1", "wg-lab"), now))
			}
			if _, p := l.plan(labNet, Options{}); !p.Empty() || len(p.Problems) > 0 {
				t.Errorf("after rotate:\n%s", render(p))
			}
		})
	}
}
