package node

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/wgconf"
)

// CF-15: a write can keep the preshared key the config on the node has for
// a peer (Write.KeepPSKs), instead of the one stored for that peer, which
// the peer may not have.
func TestWriteKeepsAPresharedKey(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			e := setup(t, shell, "none")
			e.n.EnsureKey(ctx, "wg-lab")
			loaded, _ := wgconf.GeneratePSK()
			stored, _ := wgconf.GeneratePSK()
			if err := e.n.SetPSKs(ctx, "wg-lab", map[string]string{"nas": loaded}); err != nil {
				t.Fatal(err)
			}
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true)}); err != nil {
				t.Fatal(err)
			}
			conf := filepath.Join(e.Dir, "wg-lab.conf")
			file := filepath.Join(e.Dir, "wg-lab.psk.nas")
			// A new key stored for nas, which nas doesn't have.
			e.n.SetPSKs(ctx, "wg-lab", map[string]string{"nas": stored})

			pub, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true), KeepPSKs: []string{"nas"}})
			if err != nil {
				t.Fatal(err)
			}
			if c, _ := os.ReadFile(conf); !strings.Contains(string(c), "PresharedKey = "+loaded+"\n") {
				t.Errorf("the config didn't keep its key:\n%s", c)
			}
			if b, _ := os.ReadFile(file); strings.TrimSpace(string(b)) != stored {
				t.Error("the stored key changed")
			}
			if wgconf.Hash(pub) != wgconf.Hash(rendered(true)) || strings.Contains(string(pub), loaded) {
				t.Errorf("public form:\n%s", pub)
			}

			// Without KeepPSKs the stored key goes in, as before.
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true)}); err != nil {
				t.Fatal(err)
			}
			if c, _ := os.ReadFile(conf); !strings.Contains(string(c), "PresharedKey = "+stored+"\n") {
				t.Errorf("the config didn't load the stored key:\n%s", c)
			}
		})
	}
}

// TestWriteKeepsOnlyAKeyThatIsThere: the config on the node no longer has a
// key for the peer, or not one wg reads; the write stops, names the file
// and not what is in it, and changes nothing.
func TestWriteKeepsOnlyAKeyThatIsThere(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		for _, tc := range []struct{ name, line, want string }{
			{"no key", "", "has no preshared key for nas any more"},
			{"a damaged key", "PresharedKey = notakey!", "doesn't hold a valid preshared key for nas"},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				e := setup(t, shell, "none")
				e.n.EnsureKey(ctx, "wg-lab")
				psk, _ := wgconf.GeneratePSK()
				e.n.SetPSKs(ctx, "wg-lab", map[string]string{"nas": psk})
				if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true)}); err != nil {
					t.Fatal(err)
				}
				conf := filepath.Join(e.Dir, "wg-lab.conf")
				c, _ := os.ReadFile(conf)
				edited := strings.Replace(string(c), "PresharedKey = "+psk+"\n", tc.line+"\n", 1)
				e.WriteFile("wg-lab.conf", edited)
				_, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true), KeepPSKs: []string{"nas"}})
				if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "notakey") {
					t.Fatalf("err = %v", err)
				}
				if c, _ := os.ReadFile(conf); string(c) != edited {
					t.Errorf("the config changed:\n%s", c)
				}
				if left, _ := filepath.Glob(filepath.Join(e.Dir, "*.new")); len(left) > 0 {
					t.Errorf("left %v", left)
				}
			})
		}
	}
}

// TestKeepPSKsNamesAPeerWithAKey: Write takes only peers the config gives a
// preshared key, and sends nothing to the node otherwise.
func TestKeepPSKsNamesAPeerWithAKey(t *testing.T) {
	e := setup(t, nodetest.Shell(t), "none")
	for _, tc := range []struct {
		config []byte
		keep   string
	}{
		{rendered(false), "nas"},
		{rendered(true), "pi"},
		{rendered(true), "nas pi"},
	} {
		_, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: tc.config, KeepPSKs: strings.Fields(tc.keep)})
		if err == nil || !strings.Contains(err.Error(), "no preshared key for a peer named") {
			t.Errorf("keep %q: %v", tc.keep, err)
		}
	}
	if log := e.Log(); log != "" {
		t.Errorf("ran on the node:\n%s", log)
	}
}

// TestWriteKeepsTheKeyWgRuns: the config's key line for the peer was edited
// by hand. A write that keeps it (WG_PSK_KEEP) keeps the key wg runs, which
// is the one the probe reports: of two lines the last, and the key without
// a comment after it or spaces around it (the Stage 4 sign-off's suggestion
// 2). Nothing here prints a key.
func TestWriteKeepsTheKeyWgRuns(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		for _, tc := range []struct {
			name string
			line func(loaded, other string) string
		}{
			{"two lines", func(loaded, other string) string {
				return "PresharedKey = " + other + "\nPresharedKey = " + loaded
			}},
			{"a trailing comment", func(loaded, _ string) string {
				return "PresharedKey = " + loaded + " # put back by hand"
			}},
			{"a comment, spaces, a tab and a CR", func(loaded, _ string) string {
				return "  presharedkey\t= " + loaded + " #x\r"
			}},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				e := setup(t, shell, "none")
				e.n.EnsureKey(ctx, "wg-lab")
				loaded, _ := wgconf.GeneratePSK()
				other, _ := wgconf.GeneratePSK()
				stored, _ := wgconf.GeneratePSK()
				if err := e.n.SetPSKs(ctx, "wg-lab", map[string]string{"nas": loaded}); err != nil {
					t.Fatal(err)
				}
				if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true)}); err != nil {
					t.Fatal(err)
				}
				conf := filepath.Join(e.Dir, "wg-lab.conf")
				c, _ := os.ReadFile(conf)
				e.WriteFile("wg-lab.conf", strings.Replace(string(c), "PresharedKey = "+loaded+"\n", tc.line(loaded, other)+"\n", 1))
				e.n.SetPSKs(ctx, "wg-lab", map[string]string{"nas": stored})

				f, err := e.n.Probe(ctx, []string{"wg-lab"})
				if err != nil {
					t.Fatal(err)
				}
				if got := f.Ifaces["wg-lab"].PSKConf["nas"]; got != wgconf.PSKHash(loaded) {
					t.Errorf("the probe reports another key for nas than the one wg runs (other: %v)", got == wgconf.PSKHash(other))
				}
				if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true), KeepPSKs: []string{"nas"}}); err != nil {
					t.Fatalf("write: %v", err)
				}
				c, _ = os.ReadFile(conf)
				if !strings.Contains(string(c), "\nPresharedKey = "+loaded+"\n") || strings.Contains(string(c), other) || strings.Contains(string(c), stored) {
					t.Errorf("the config didn't keep the key wg ran (other: %v, stored: %v)", strings.Contains(string(c), other), strings.Contains(string(c), stored))
				}
			})
		}
	}
}
