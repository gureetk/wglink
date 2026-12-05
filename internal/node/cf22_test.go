package node

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
)

// CF-22: the text plan compares leaves a config's private key out, so a
// config whose key line was taken out or damaged looked the same as the
// one wglink wrote. The probe says so now, and reads the key line as wg
// does, so that one wg takes isn't reported as damaged.
func TestProbeReadsTheConfigKeyAsWgDoes(t *testing.T) {
	const other = "priv00000000000000000000000000000000000077A="
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := setup(t, shell, "none")
			pub, _, err := e.n.EnsureKey(ctx, "wg-lab")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false)}); err != nil {
				t.Fatal(err)
			}
			// Down, so that only the config's key is read.
			e.SetDown("wg-lab")
			path := filepath.Join(e.Dir, "wg-lab.conf")
			written, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			key, err := os.ReadFile(filepath.Join(e.Dir, "wg-lab.key"))
			if err != nil {
				t.Fatal(err)
			}
			line := "PrivateKey = " + strings.TrimSpace(string(key))
			if !strings.Contains(string(written), "[Interface]\n"+line+"\n") {
				t.Fatalf("written config:\n%s", written)
			}
			for _, tc := range []struct {
				name, line string
				pub, bad   string // the config's public key as probed, or what is wrong with its key
			}{
				{"as written", line, pub, ""},
				{"without spaces", strings.ReplaceAll(line, " ", ""), pub, ""},
				{"in other case, with tabs", "\tprivatekey\t=\t" + strings.TrimPrefix(line, "PrivateKey = ") + "\t", pub, ""},
				{"with a comment", line + " # mine", pub, ""},
				{"with a carriage return", line + "\r", pub, ""},
				{"after another", "PrivateKey = " + other + "\n" + line, pub, ""},
				{"another key", "PrivateKey = " + other, "pub000000000000000000000000000000000000077A=", ""},
				{"taken out", "", "", "missing"},
				{"commented out", "# " + line, "", "missing"},
				{"in the peer section", "@peer", "", "missing"},
				{"damaged", "PrivateKey = not-a-key", "", "invalid"},
				{"cut short", line[:len(line)-4], "", "invalid"},
				{"empty", "PrivateKey =", "", "invalid"},
				{"with more after it", line + " x", "", "invalid"},
				{"before a damaged one", line + "\nPrivateKey = not-a-key", "", "invalid"},
				// Every line ends in CR LF, [Interface] too, as after an
				// edit on Windows; wg reads it all the same.
				{"CR LF on every line", "@crlf", pub, ""},
			} {
				text := strings.Replace(string(written), line+"\n", tc.line+"\n", 1)
				switch tc.line {
				case "":
					text = strings.Replace(string(written), line+"\n", "", 1)
				case "@peer":
					text = strings.Replace(string(written), line+"\n", "", 1) + line + "\n"
				case "@crlf":
					text = strings.ReplaceAll(string(written), "\n", "\r\n")
				}
				if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
				f, err := e.n.Probe(ctx, []string{"wg-lab"})
				if err != nil {
					t.Fatalf("%s: %v", tc.name, err)
				}
				i := f.Ifaces["wg-lab"]
				if i.ConfPub != tc.pub || i.ConfKeyBad != tc.bad || i.PubKey != pub || i.Up || len(i.BadKeys) > 0 {
					t.Errorf("%s: config key %q, bad %q, key file %q, up %v, bad keys %v; want config key %q, bad %q", tc.name, i.ConfPub, i.ConfKeyBad, i.PubKey, i.Up, i.BadKeys, tc.pub, tc.bad)
				}
				if stale := tc.pub != pub; i.StaleKey() != stale {
					t.Errorf("%s: StaleKey = %v", tc.name, !stale)
				}
				if strings.Contains(string(i.Config), "not-a-key") || strings.Contains(string(i.Config), strings.TrimPrefix(line, "PrivateKey = ")) {
					t.Errorf("%s: config as probed:\n%s", tc.name, i.Config)
				}
			}
		})
	}
}

// A config wglink didn't write reports no more than before: the public key
// of a key it has, and nothing about one it lacks.
func TestProbeSaysNothingOfAKeyAConfigItDidntWriteLacks(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := setup(t, shell, "none")
			if _, _, err := e.n.EnsureKey(ctx, "wg-lab"); err != nil {
				t.Fatal(err)
			}
			for _, text := range []string{"[Interface]\nListenPort = 1\n", "[Interface]\nPrivateKey = not-a-key\n"} {
				e.WriteFile("wg-lab.conf", text)
				f, err := e.n.Probe(ctx, []string{"wg-lab"})
				if err != nil {
					t.Fatal(err)
				}
				if i := f.Ifaces["wg-lab"]; i.Conf != ConfUnmanaged || i.ConfPub != "" || i.ConfKeyBad != "" || i.StaleKey() {
					t.Errorf("%q: config %v, config key %q, bad %q", text, i.Conf, i.ConfPub, i.ConfKeyBad)
				}
			}
		})
	}
}

// The parser takes "missing" and "invalid", and anything else as a key that
// can't be read: the config needs writing again whatever it was.
func TestConfKeyParsed(t *testing.T) {
	for arg, want := range map[string]string{"missing": "missing", "invalid": "invalid", "": "invalid", "gone\x1b[2J": "invalid"} {
		out := "@probe 1\n@have wg\n@iface wg-lab\n@conf managed\n@pub " + keyA + "\n@confkey " + arg + "\n@end\n"
		f, err := Node{Runner: canned(out)}.Probe(ctx, []string{"wg-lab"})
		if err != nil {
			t.Fatal(err)
		}
		if i := f.Ifaces["wg-lab"]; i.ConfKeyBad != want || !i.StaleKey() {
			t.Errorf("@confkey %q: bad %q, stale %v", arg, i.ConfKeyBad, i.StaleKey())
		}
	}
}

// TestProbeTellsADamagedKeyFileFromAGoneOne: a key file wg can't read
// gives "@pub" with nothing after it, and one that is gone or empty no
// "@pub" line; Go reads the first as KeyFileBad. The probe's output is as
// it was: nothing new leaves the node.
func TestProbeTellsADamagedKeyFileFromAGoneOne(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		for _, tc := range []struct {
			name, key string // "" removes the file
			bad       bool
		}{
			{"a key", "keep", false},
			{"gone", "", false},
			{"empty", "empty", false}, // key.sh replaces it, as a gone one
			{"a newline", "\n", true}, // key.sh keeps it
			{"damaged", "not a key\n", true},
			{"a key and more", "more", true},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				e := setup(t, shell, "none")
				e.n.EnsureKey(ctx, "wg-lab")
				path := filepath.Join(e.Dir, "wg-lab.key")
				b, _ := os.ReadFile(path)
				switch tc.key {
				case "keep":
				case "":
					os.Remove(path)
				case "empty":
					e.WriteFile("wg-lab.key", "")
				case "more":
					e.WriteFile("wg-lab.key", strings.TrimSpace(string(b))+" and more\n")
				default:
					e.WriteFile("wg-lab.key", tc.key)
				}
				f, err := e.n.Probe(ctx, []string{"wg-lab"})
				if err != nil {
					t.Fatal(err)
				}
				i := f.Ifaces["wg-lab"]
				if i == nil || i.KeyFileBad != tc.bad || tc.key != "keep" && i.PubKey != "" || len(i.BadKeys) > 0 {
					t.Errorf("probe: %+v", i)
				}
			})
		}
	}
}
