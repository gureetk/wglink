package node

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/knownfail"
	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/wgconf"
)

// Red tests for CF-01: public keys from a node are taken without checking.
// Each runs under knownfail until Stage 1 adds one strict key validator.
//
// The checks look for the injected value itself, not for what
// wgconf.ValidKey thinks of it: ValidKey is what Stage 1 changes, and
// today's decodes base64 laxly. Each table has a key that lax decoding
// takes and wg refuses ("Key is not the correct length or format"): 44
// characters whose last character before "=" has bits set that 32 bytes
// don't use.

// Real, canonically encoded public keys, unlike the fakes' "pub000…1=".
// The fakes' keys aren't canonical either, so the strict validator will
// refuse them: making them canonical is the first commit of Stage 1 item 1.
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
	if i := f.Ifaces["wg-lab"]; i.PubKey != keyA || i.ConfPub != keyA || i.LivePub != keyA {
		t.Fatalf("good keys: %+v", i)
	}
	for _, field := range []string{"pub", "confpub", "livepub"} {
		for name, bad := range badKeys {
			t.Run(field+"/"+name, func(t *testing.T) {
				knownfail.Run(t, "CF-01", 1, knownfail.Message("Probe took @"+field), func(t testing.TB) {
					keys := map[string]string{"pub": keyA, "confpub": keyA, "livepub": keyA}
					keys[field] = bad
					f, err := Node{Runner: probeWith(keys["pub"], keys["confpub"], keys["livepub"])}.Probe(ctx, []string{"wg-lab"})
					if err != nil {
						return // refusing the whole answer is fine too
					}
					i := f.Ifaces["wg-lab"]
					for what, got := range map[string]string{"PubKey": i.PubKey, "ConfPub": i.ConfPub, "LivePub": i.LivePub} {
						if strings.Contains(got, trace(bad)) {
							t.Errorf("Probe took @%s %q as a public key: %s is %q", field, bad, what, got)
						}
					}
				})
			})
		}
	}
}

// TestWriteRefusesBadPublicKeys gives node.Write configs whose PublicKey
// lines aren't keys. It checks only the marker and placeholder names, so
// the config is installed and loaded; a key with a newline adds lines of
// its own, such as a second [Interface] with a PostUp that wg-quick runs
// as root.
func TestWriteRefusesBadPublicKeys(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	for name, key := range map[string]string{
		"not a key":     "not-a-key",
		"trailing CR":   keyA + "\r",
		"multi-line":    keyA + "\n\n[Interface]\nPostUp = touch /tmp/wglink-cf01",
		"43 characters": keyA[:43],
		"non-canonical": nonCanonicalA,
	} {
		t.Run(name, func(t *testing.T) {
			want := knownfail.Message("Write accepted a config with PublicKey", "the config was installed", "the config was loaded")
			knownfail.Run(t, "CF-01", 1, want, func(t testing.TB) {
				f := nodetest.New(t, shell, 0)
				n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
				if _, _, err := n.EnsureKey(ctx, "wg-lab"); err != nil {
					t.Fatal(err)
				}
				config := wgconf.Render(wgconf.Interface{
					Network:    "lab",
					Addresses:  []netip.Prefix{netip.MustParsePrefix("10.99.0.1/24")},
					ListenPort: 51820,
					Peers: []wgconf.Peer{{
						Name: "nas", PublicKey: key,
						AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")}, Endpoint: "nas.lan:51820",
					}},
				})
				_, err := n.Write(ctx, Write{Iface: "wg-lab", Config: config, Mode: wgconf.Restart})
				if err == nil {
					t.Errorf("Write accepted a config with PublicKey = %q", key)
				}
				if _, statErr := os.Stat(filepath.Join(f.Dir, "wg-lab.conf")); statErr == nil {
					t.Errorf("the config was installed:\n%s", wgconf.Public([]byte(readFile(f.Dir, "wg-lab.conf"))))
				}
				if strings.Contains(f.Log(), "wg-quick up wg-lab") {
					t.Errorf("the config was loaded:\n%s", f.Log())
				}
			})
		})
	}
}

func readFile(dir, name string) string {
	b, _ := os.ReadFile(filepath.Join(dir, name))
	return string(b)
}
