package node

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/wgconf"
)

// Tests for CF-01: public keys from a node must pass one strict key
// validator, wgconf.ValidKey, before wglink uses them.
//
// The checks look for the injected value itself, not for what
// wgconf.ValidKey thinks of it, so that they don't depend on the function
// they test. Each table has a key that Go's lax base64 decoding takes and
// wg refuses ("Key is not the correct length or format"): 44 characters
// whose last character before "=" has bits set that 32 bytes don't use.

// Real, canonically encoded public keys, like the fakes' "pub000…1A=".
const (
	keyA = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	keyB = "q3F4sTqKG6c4kBxD7l6ZXpXwFfXoXJpPq2mWm3c1yE0="
	// keyA and keyB with the last character's unused bits set: Go's lax
	// base64 decoder gives the same 32 bytes, wg refuses them.
	nonCanonicalA = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBml="
	nonCanonicalB = "q3F4sTqKG6c4kBxD7l6ZXpXwFfXoXJpPq2mWm3c1yE1="
)

// badKeys are values a broken or hostile node might report as a key, made
// from keyB so that they can't be confused with the good keyA in the other
// fields. The line protocol can't carry a newline inside a directive's
// argument: a multi-line key arrives as a directive and a stray line,
// which parse drops, so multi-line keys are covered where they can arrive
// whole (the state file, and the config node.Write is given).
var badKeys = map[string]string{
	"not a key":          "not-a-key",
	"trailing CR":        keyB + "\r",
	"trailing word":      keyB + " extra",
	"not base64":         strings.Repeat("!", 43) + "=",
	"43 characters":      keyB[:43],
	"empty-looking text": "(none)",
	"non-canonical":      nonCanonicalB,
}

// trace is the part of an injected value that shows it was taken: its
// first 40 characters, which survive trimming and truncation.
func trace(bad string) string {
	bad = strings.TrimSpace(bad)
	if len(bad) > 40 {
		return bad[:40]
	}
	return bad
}

// canned is a node that prints the same output whatever it is asked.
type canned string

func (c canned) Run(context.Context, []string, []byte) ([]byte, error) { return []byte(c), nil }
func (c canned) String() string                                        { return "canned" }

// probeWith is probe output for wg-lab, managed and up, with each key
// field as given.
func probeWith(pub, confpub, livepub string) canned {
	return canned("@probe 1\n@uid 0\n@have wg\n@have wg-quick\n@service none\n" +
		"@iface wg-lab\n@conf managed\n@section config\n|" + wgconf.MarkerPrefix + " (network lab)\n|[Interface]\n" +
		"@pub " + pub + "\n@confpub " + confpub + "\n@up\n@livepub " + livepub + "\n@end\n")
}

func TestProbeRejectsBadKeys(t *testing.T) {
	// Control: good keys are taken as they are.
	f, err := Node{Runner: probeWith(keyA, keyA, keyA)}.Probe(ctx, []string{"wg-lab"})
	if err != nil {
		t.Fatal(err)
	}
	if i := f.Ifaces["wg-lab"]; i.PubKey != keyA || i.ConfPub != keyA || i.LivePub != keyA || len(i.BadKeys) > 0 || i.LiveKeyless {
		t.Fatalf("good keys: %+v", i)
	}
	where := map[string]string{"pub": "key file", "confpub": "config", "livepub": "running interface"}
	for _, field := range []string{"pub", "confpub", "livepub"} {
		for name, bad := range badKeys {
			t.Run(field+"/"+name, func(t *testing.T) {
				keys := map[string]string{"pub": keyA, "confpub": keyA, "livepub": keyA}
				keys[field] = bad
				f, err := Node{Runner: probeWith(keys["pub"], keys["confpub"], keys["livepub"])}.Probe(ctx, []string{"wg-lab"})
				if err != nil {
					t.Fatal(err)
				}
				i := f.Ifaces["wg-lab"]
				for what, got := range map[string]string{"PubKey": i.PubKey, "ConfPub": i.ConfPub, "LivePub": i.LivePub} {
					if strings.Contains(got, trace(bad)) {
						t.Errorf("Probe took @%s %q as a public key: %s is %q", field, bad, what, got)
					}
				}
				// The plan refuses on BadKeys. wg prints "(none)" for an
				// interface without a private key, which is no key, not a
				// bad one.
				switch {
				case field == "livepub" && bad == "(none)":
					if !i.LiveKeyless || len(i.BadKeys) > 0 || !i.StaleKey() {
						t.Errorf("@livepub (none): %+v", i)
					}
				case !slices.Equal(i.BadKeys, []string{where[field]}):
					t.Errorf("@%s %q: BadKeys = %q, want %q", field, bad, i.BadKeys, where[field])
				}
			})
		}
	}
}

// TestWriteRefusesBadPublicKeys gives node.Write configs whose PublicKey
// lines aren't keys. A key with a newline would add lines of its own, such
// as a second [Interface] with a PostUp that wg-quick runs as root. Write
// must refuse each before anything runs on the node.
func TestWriteRefusesBadPublicKeys(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	for name, key := range map[string]string{
		"not a key":     "not-a-key",
		"trailing CR":   keyA + "\r",
		"multi-line":    keyA + "\n\n[Interface]\nPostUp = touch /tmp/wglink-cf01",
		"43 characters": keyA[:43],
		"non-canonical": nonCanonicalA,
		"placeholder":   "(new key for nas)",
	} {
		t.Run(name, func(t *testing.T) {
			config := wgconf.Render(wgconf.Interface{
				Network:    "lab",
				Addresses:  []netip.Prefix{netip.MustParsePrefix("10.99.0.1/24")},
				ListenPort: 51820,
				Peers: []wgconf.Peer{{
					Name: "nas", PublicKey: key,
					AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")}, Endpoint: "nas.lan:51820",
				}},
			})
			checkWriteRefuses(t, shell, config)
		})
	}
}

// counting is a runner that counts the scripts it runs.
type counting struct {
	runner.Runner
	runs *int
}

func (c counting) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	*c.runs++
	return c.Runner.Run(ctx, argv, stdin)
}

// checkWriteRefuses fails t unless Write refuses config for wg-lab before
// it runs anything on the node, so that nothing is installed or loaded.
// The node has every key the config could ask for, so a Write that does
// run gets as far as loading it.
func checkWriteRefuses(t *testing.T, shell []string, config []byte) {
	t.Helper()
	f := nodetest.New(t, shell, 0)
	runs := 0
	n := Node{Runner: counting{f.Runner(), &runs}, Dir: f.Dir, Service: "none"}
	if _, _, err := n.EnsureKey(ctx, "wg-lab"); err != nil {
		t.Fatal(err)
	}
	for _, peer := range []string{"nas", "pi"} {
		f.WriteFile("wg-lab.psk."+peer, secret(peer+" psk")+"\n")
	}
	runs = 0
	_, err := n.Write(ctx, Write{Iface: "wg-lab", Config: config, Mode: wgconf.Restart})
	switch {
	case err == nil:
		t.Errorf("Write accepted this config:\n%s", wgconf.Public(config))
	case runs > 0:
		t.Errorf("Write ran a script on the node before it failed: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(f.Dir, "wg-lab.conf")); statErr == nil {
		t.Errorf("the config was installed:\n%s", wgconf.Public([]byte(readFile(f.Dir, "wg-lab.conf"))))
	}
	if strings.Contains(f.Log(), "wg-quick up wg-lab") {
		t.Errorf("the config was loaded:\n%s", f.Log())
	}
}

// swapPeers puts a rendered config's two peer sections the other way round.
func swapPeers(config string) string {
	parts := strings.Split(config, "\n\n")
	return parts[0] + "\n\n" + parts[2] + "\n" + strings.TrimSuffix(parts[1], "\n") + "\n"
}

// TestWriteRefusesOddShapes: Write takes only text in the exact form
// wgconf.Render gives, so that no value can carry lines of its own and no
// one can hand it settings wglink doesn't write.
func TestWriteRefusesOddShapes(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	two := wgconf.Interface{
		Network:    "lab",
		Addresses:  []netip.Prefix{netip.MustParsePrefix("10.99.0.1/24")},
		ListenPort: 51820,
		Peers: []wgconf.Peer{
			{Name: "nas", PublicKey: keyA, PresharedKey: true, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")}, Endpoint: "nas.lan:51820"},
			{Name: "pi", PublicKey: keyB, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.3/32")}, Keepalive: 25},
		},
	}
	good := string(wgconf.Render(two))
	// Control: Render's own text goes through.
	f := nodetest.New(t, shell, 0)
	n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
	if _, _, err := n.EnsureKey(ctx, "wg-lab"); err != nil {
		t.Fatal(err)
	}
	f.WriteFile("wg-lab.psk.nas", secret("nas psk")+"\n")
	if _, err := n.Write(ctx, Write{Iface: "wg-lab", Config: []byte(good)}); err != nil {
		t.Fatalf("Render's own text: %v", err)
	}
	dup := two
	dup.Peers = []wgconf.Peer{two.Peers[0], two.Peers[1]}
	dup.Peers[1].PublicKey = keyA
	for name, config := range map[string]string{
		"PostUp":                 strings.Replace(good, "ListenPort = 51820\n", "ListenPort = 51820\nPostUp = touch /tmp/wglink-cf01\n", 1),
		"second [Interface]":     good + "\n[Interface]\nPostUp = touch /tmp/wglink-cf01\n",
		"lower-case postup":      strings.Replace(good, "[Peer]\n# pi\n", "[Peer]\n# pi\npostup = touch /tmp/wglink-cf01\n", 1),
		"Table":                  strings.Replace(good, "ListenPort = 51820\n", "ListenPort = 51820\nTable = off\n", 1),
		"extra comment":          strings.Replace(good, "[Interface]\n", "[Interface]\n# hello\n", 1),
		"trailing space":         strings.Replace(good, "PersistentKeepalive = 25\n", "PersistentKeepalive = 25 \n", 1),
		"CRLF":                   strings.ReplaceAll(good, "\n", "\r\n"),
		"another peer's PSK":     strings.Replace(good, "PresharedKey = @nas", "PresharedKey = @pi", 1),
		"no marker":              strings.SplitN(good, "\n", 2)[1],
		"marker with more":       strings.Replace(good, "replaced on the next apply.", "replaced on the next apply. Also this.", 1),
		"peers out of order":     swapPeers(good),
		"two peers with one key": string(wgconf.Render(dup)),
		"value after a comment":  strings.Replace(good, "Endpoint = nas.lan:51820", "Endpoint = nas.lan:51820 # PostUp = x", 1),
		"peer name with a slash": strings.Replace(good, "# pi\n", "# ../pi\n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if config == good {
				t.Fatal("the case doesn't change the config")
			}
			checkWriteRefuses(t, shell, []byte(config))
		})
	}
}

func readFile(dir, name string) string {
	b, _ := os.ReadFile(filepath.Join(dir, name))
	return string(b)
}

// statusWith is status output for wg-lab, up, whose dump has the given
// interface public key and one peer with the given key, as status.sh
// prints it once the private key and the preshared key are masked.
func statusWith(ifaceKey, peerKey string) canned {
	return canned("@now 1000\n@iface wg-lab up\n" +
		"|(hidden)\t" + ifaceKey + "\t51820\toff\n" +
		"|" + peerKey + "\t(set)\t192.168.1.20:51820\t10.99.0.2/32\t900\t5\t6\toff\n" +
		"@end\n")
}

// TestStatusRejectsBadDumpKeys: Status reads the interface's and each
// peer's public key from wg's dump, and "wglink status" prints them. The
// dump comes from the node, so a broken or hostile node could put any text
// there. Status must refuse a dump with a key that isn't a valid key, in
// either place, and say which key without quoting it; "(none)", which wg
// prints for an interface without a private key, is no key, not a bad one.
func TestStatusRejectsBadDumpKeys(t *testing.T) {
	// Controls: good keys, and an interface without a key.
	for _, ifaceKey := range []string{keyA, "(none)"} {
		s, err := Node{Runner: statusWith(ifaceKey, keyB)}.Status(ctx, []string{"wg-lab"}, nil)
		if err != nil {
			t.Fatalf("interface key %q: %v", ifaceKey, err)
		}
		i := s.Ifaces["wg-lab"]
		want := ifaceKey
		if ifaceKey == "(none)" {
			want = ""
		}
		if i == nil || i.PublicKey != want || len(i.Peers) != 1 || i.Peers[0].PublicKey != keyB {
			t.Fatalf("interface key %q: %+v", ifaceKey, i)
		}
	}
	bad := map[string]string{
		"not a key":     "not-a-key",
		"non-canonical": nonCanonicalB,
		"escape byte":   keyB[:20] + "\x1b" + keyB[21:],
		"escape codes":  "\x1b[2J\x1b]0;owned\x07" + keyB,
	}
	for _, where := range []string{"interface", "peer"} {
		for name, key := range bad {
			t.Run(where+"/"+name, func(t *testing.T) {
				ifaceKey, peerKey := keyA, keyB
				if where == "interface" {
					ifaceKey = key
				} else {
					peerKey = key
				}
				s, err := Node{Runner: statusWith(ifaceKey, peerKey)}.Status(ctx, []string{"wg-lab"}, nil)
				if err == nil {
					t.Fatalf("Status took a dump whose %s key is %q: %+v", where, key, s.Ifaces["wg-lab"])
				}
				msg := err.Error()
				if !strings.Contains(msg, "wg-lab") || !strings.Contains(msg, where) {
					t.Errorf("the error should name the interface and which key: %v", err)
				}
				if strings.Contains(msg, trace(key)) || strings.ContainsAny(msg, "\x1b\x07") {
					t.Errorf("the error quotes the key: %q", msg)
				}
			})
		}
	}
}
