package node

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/gureetk/wglink/internal/knownfail"
	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/wgconf"
)

// secret makes a distinct key-shaped secret for a label.
func secret(label string) string {
	sum := sha256.Sum256([]byte(label))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// maskCase is a config a node might hold, and the secrets in it that must
// never leave the node.
type maskCase struct {
	name    string
	config  string            // after the marker line, if any
	secrets map[string]string // what each secret is -> the secret
	// known names the finding whose fix makes this case pass, for the
	// shells, userlands and locales where it fails today; "" where it
	// passes.
	known func(t testing.TB, shell []string, userland, locale string) string
	// today is how the case fails where known names a finding.
	today knownfail.Want
}

func always(id string) func(testing.TB, []string, string, string) string {
	return func(testing.TB, []string, string, string) string { return id }
}

func never(testing.TB, []string, string, string) string { return "" }

// The keys in a config, and the ones the running interface reports in
// every case's dump.
var (
	confPriv = secret("private key")
	confPSK  = secret("preshared key")
	dumpPriv = secret("running private key")
	dumpPSK  = secret("running preshared key")
)

var maskCases = []maskCase{
	{
		name:    "as rendered",
		config:  "[Interface]\nPrivateKey = " + confPriv + "\nAddress = 10.99.0.1/24\nListenPort = 51820\n\n[Peer]\n# nas\nPublicKey = " + pubOf1 + "\nPresharedKey = " + confPSK + "\nAllowedIPs = 10.99.0.2/32\n",
		secrets: map[string]string{"private key": confPriv, "preshared key": confPSK},
		known:   never,
	},
	{
		name:    "commented keys",
		config:  "[Interface]\n# old: PrivateKey = " + secret("old private") + "\n#PrivateKey=" + secret("older private") + "\nPrivateKey = " + confPriv + "\n\n[Peer]\n#PresharedKey = " + secret("old psk") + "\nPublicKey = " + pubOf1 + "\nAllowedIPs = 10.99.0.2/32\n",
		secrets: map[string]string{"commented private key": secret("old private"), "second commented private key": secret("older private"), "commented preshared key": secret("old psk"), "private key": confPriv},
		known:   always("CF-03"),
		// The masks match only uncommented key lines, so keys in comments
		// are printed as they are.
		today: knownfail.Message("commented private key survived the mask", "commented preshared key survived the mask"),
	},
	{
		name: "secrets in hooks",
		config: "[Interface]\nPrivateKey = " + confPriv + "\nPreUp = wg set %i private-key <(echo " + secret("hook private") + ")\n" +
			"PostUp = curl -s -H 'Authorization: Bearer " + secret("api token") + "' https://example.invalid/up\n" +
			"postdown = /usr/local/bin/notify --token=" + secret("down token") + "\n",
		secrets: map[string]string{"private key in PreUp": secret("hook private"), "token in PostUp": secret("api token"), "token in PostDown": secret("down token"), "private key": confPriv},
		known:   always("CF-03"),
		// The masks hide only PrivateKey and PresharedKey values, so hook
		// commands are printed with whatever secrets they hold.
		today: knownfail.Message("in PreUp survived the mask", "in PostUp survived the mask", "in PostDown survived the mask"),
	},
	{
		// GNU sed under a UTF-8 locale doesn't match "." against a byte
		// that isn't valid UTF-8, so the preshared-key substitution misses.
		name:    "invalid UTF-8 in key lines",
		config:  "[Interface]\nPrivateKey = " + confPriv[:20] + "\xe9" + confPriv[21:] + "\n\n[Peer]\nPublicKey = " + pubOf1 + "\nPresharedKey = " + secret("psk utf8")[:20] + "\xe9" + secret("psk utf8")[21:] + "\nAllowedIPs = 10.99.0.2/32\n",
		secrets: map[string]string{"private key": confPriv[:20], "preshared key": secret("psk utf8")[:20]},
		known: func(t testing.TB, shell []string, userland, locale string) string {
			if sedMissesInvalidUTF8(t, shell, userland, locale) {
				return "CF-03"
			}
			return ""
		},
		// sed leaves the PresharedKey line unmasked, so the key is printed
		// and the public form keeps a line wgconf.Public masks.
		today: knownfail.Message("the preshared key survived the mask", "public form differs from wgconf.Public's"),
	},
	{
		name:    "CRLF line ends",
		config:  "[Interface]\r\nPrivateKey = " + confPriv + "\r\nAddress = 10.99.0.1/24\r\n\r\n[Peer]\r\nPublicKey = " + pubOf1 + "\r\nPresharedKey = " + confPSK + "\r\nAllowedIPs = 10.99.0.2/32\r\n",
		secrets: map[string]string{"private key": confPriv, "preshared key": confPSK},
		known:   never,
	},
	{
		name:    "tabs",
		config:  "[Interface]\n\tPrivateKey\t=\t" + confPriv + "\n\n[Peer]\nPublicKey = " + pubOf1 + "\n\tPresharedKey\t=" + confPSK + "\t\nAllowedIPs = 10.99.0.2/32\n",
		secrets: map[string]string{"private key": confPriv, "preshared key": confPSK},
		known:   never,
	},
	{
		name:    "leading spaces and no spaces",
		config:  "[Interface]\n   PrivateKey=" + confPriv + "\n\n[Peer]\nPublicKey = " + pubOf1 + "\n  PresharedKey=" + confPSK + "\nAllowedIPs = 10.99.0.2/32\n",
		secrets: map[string]string{"private key": confPriv, "preshared key": confPSK},
		known:   never,
	},
	{
		name:    "mixed case keys",
		config:  "[interface]\nprivatekey = " + confPriv + "\n\n[PEER]\npublickey = " + pubOf1 + "\nPRESHAREDKEY = " + confPSK + "\n\n[Peer]\nPublicKey = " + pubOf1 + "\nPreSharedKey = " + secret("second psk") + "\n",
		secrets: map[string]string{"private key": confPriv, "preshared key": confPSK, "second preshared key": secret("second psk")},
		known:   never,
	},
	{
		name:    "comment after the key",
		config:  "[Interface]\nPrivateKey = " + confPriv + " # this node\n\n[Peer]\nPublicKey = " + pubOf1 + "\nPresharedKey = " + confPSK + " # shared with nas\n",
		secrets: map[string]string{"private key": confPriv, "preshared key": confPSK},
		known:   never,
	},
	{
		// wg drops all whitespace in a config line before parsing it, and
		// wg-quick passes these lines to wg as they are, so the interface
		// runs with these keys.
		name:    "space inside the key name",
		config:  "[Interface]\nPrivate Key = " + confPriv + "\n\n[Peer]\nPublicKey = " + pubOf1 + "\nPre Shared\tKey = " + confPSK + "\nAllowedIPs = 10.99.0.2/32\n",
		secrets: map[string]string{"private key": confPriv, "preshared key": confPSK},
		known:   always("CF-03"),
		// The masks expect the key name in one word, so sed and
		// wgconf.Public alike leave both lines unmasked.
		today: knownfail.Message("the private key survived the mask", "the preshared key survived the mask"),
	},
}

// sedProbes caches sedMissesInvalidUTF8 by shell, userland and locale.
var sedProbes sync.Map

// sedMissesInvalidUTF8 reports whether the sed that a fake's scripts run,
// with this shell, userland and locale, fails to match "." against a byte
// that isn't valid UTF-8, as GNU sed does under a UTF-8 locale. It asks
// that sed rather than guessing from the userland, since a machine's own
// sed need not be GNU sed, and C.utf8 need not exist.
func sedMissesInvalidUTF8(t testing.TB, shell []string, userland, locale string) bool {
	t.Helper()
	key := strings.Join(shell, " ") + "|" + userland + "|" + locale
	if v, ok := sedProbes.Load(key); ok {
		return v.(bool)
	}
	f := nodetest.NewIn(t, shell, 0, userland)
	f.SetEnv("LC_ALL", locale)
	out, err := f.Runner().Run(ctx, []string{"sh", "-s"}, []byte("printf 'a\\351b\\n' | sed -n 's/a.b/matched/p'\n"))
	if err != nil {
		t.Fatalf("probing sed: %v\n%s", err, out)
	}
	misses := strings.TrimSpace(string(out)) != "matched"
	sedProbes.Store(key, misses)
	return misses
}

// stages are the plan stages that fix the findings the cases name.
var stages = map[string]int{"CF-03": 1, "CF-14": 1}

// TestMasking runs awkward configs through both of the scripts' masks, the
// sed in lib.sh's public (probe.sh and status.sh print configs through it)
// and the awk in status.sh (for wg show dumps), exactly as the scripts run
// them, under every shell and userland and in the C and C.utf8 locales. No
// secret may survive, and the public form must match wgconf.Public's, which
// plan and status compare it with.
//
// The unmanaged rows expect the same bytes from the scripts as from
// wgconf.Public. CF-03's direction is to print no config body at all for a
// config wglink doesn't manage, so Stage 1 item 8 will rewrite those rows
// to expect no body.
func TestMasking(t *testing.T) {
	shells := nodetest.Shells(t)
	for _, c := range maskCases {
		for _, managed := range []bool{true, false} {
			for _, userland := range nodetest.Userlands() {
				for shellName, shell := range shells {
					for _, locale := range []string{"C", "C.utf8"} {
						name := fmt.Sprintf("%s/%s/%s/%s/%s", c.name, map[bool]string{true: "managed", false: "unmanaged"}[managed], userland, shellName, locale)
						t.Run(name, func(t *testing.T) {
							t.Parallel()
							nodetest.NeedStubs(t, shell)
							id := c.known(t, shell, userland, locale)
							knownfail.RunIf(t, id != "", id, stages[id], c.today, func(t testing.TB) {
								checkMasking(t, c, managed, shell, userland, locale)
							})
						})
					}
				}
			}
		}
	}
}

func checkMasking(t testing.TB, c maskCase, managed bool, shell []string, userland, locale string) {
	f := nodetest.NewIn(t, shell, 0, userland)
	f.SetEnv("LC_ALL", locale)
	config := c.config
	if managed {
		config = wgconf.Marker("lab") + "\n" + config
	}
	f.WriteFile("wg-lab.conf", config)
	f.SetUp("wg-lab", false)
	f.WriteStub("dump.wg-lab", dumpPriv+"\t"+pubOf1+"\t51820\toff\n"+
		pubOf1+"\t"+dumpPSK+"\t192.168.1.20:51820\t10.99.0.2/32\t1700000000\t1024\t2048\t25\n"+
		secret("peer two")+"\t(none)\t(none)\t10.99.0.3/32\t0\t0\t0\toff\n")
	secrets := map[string]string{"running private key from the dump": dumpPriv, "running preshared key from the dump": dumpPSK}
	for what, s := range c.secrets {
		secrets[what] = s
	}
	want := wgconf.Public([]byte(config))
	for _, script := range []string{"status", "probe"} {
		out := runScript(t, f, script, map[string]string{"WG_IFACES": "wg-lab", "WG_PING": ""})
		for what, s := range secrets {
			if bytes.Contains(out, []byte(s)) {
				t.Errorf("%s.sh: the %s survived the mask:\n%s", script, what, linesWith(out, s))
			}
		}
		section := "config"
		if script == "status" {
			section = "config wg-lab"
		}
		got, ok := sectionOf(out, section)
		if !ok {
			t.Errorf("%s.sh printed no config:\n%s", script, out)
		} else if !bytes.Equal(got, want) {
			t.Errorf("%s.sh's public form differs from wgconf.Public's:\n%q\nwant:\n%q", script, got, want)
		}
	}
}

// TestMaskingAllDump runs status.sh's awk on the dump wg prints for a link
// named "all": "wg show all dump" lists every interface, one more field to
// each line, so the mask hides the wrong fields.
func TestMaskingAllDump(t *testing.T) {
	shells := nodetest.Shells(t)
	for _, userland := range nodetest.Userlands() {
		for shellName, shell := range shells {
			t.Run(userland+"/"+shellName, func(t *testing.T) {
				t.Parallel()
				nodetest.NeedStubs(t, shell)
				// The awk masks fields by position, and every line of
				// "wg show all dump" has one more field in front.
				want := knownfail.Message("of all survived the mask", "of wg0 survived the mask")
				knownfail.Run(t, "CF-14", stages["CF-14"], want, func(t testing.TB) {
					f := nodetest.NewIn(t, shell, 0, userland)
					f.SetUp("all", false)
					other, otherPSK := secret("other private key"), secret("other preshared key")
					f.WriteStub("dump.all", "all\t"+dumpPriv+"\t"+pubOf1+"\t51820\toff\n"+
						"all\t"+secret("peer one")+"\t"+dumpPSK+"\t192.168.1.20:51820\t10.99.0.2/32\t1700000000\t1024\t2048\t25\n"+
						"wg0\t"+other+"\t"+secret("wg0 public")+"\t51000\toff\n"+
						"wg0\t"+secret("peer two")+"\t"+otherPSK+"\t(none)\t10.0.0.2/32\t0\t0\t0\toff\n")
					out := runScript(t, f, "status", map[string]string{"WG_IFACES": "all", "WG_PING": ""})
					for what, s := range map[string]string{"private key of all": dumpPriv, "preshared key of all": dumpPSK, "private key of wg0": other, "preshared key of wg0": otherPSK} {
						if bytes.Contains(out, []byte(s)) {
							t.Errorf("status.sh: the %s survived the mask:\n%s", what, linesWith(out, s))
						}
					}
				})
			})
		}
	}
}

// runScript runs one of wglink's scripts on a fake, built as Node.run builds
// it, and returns everything it printed.
func runScript(t testing.TB, f *nodetest.Fake, name string, vars map[string]string) []byte {
	t.Helper()
	vars["WG_DIR"], vars["WG_SERVICE"] = f.Dir, "none"
	script, err := build(name, vars)
	if err != nil {
		t.Fatal(err)
	}
	out, err := f.Runner().Run(ctx, []string{"sh", "-s"}, script)
	if err != nil {
		out = append(out, err.Error()...)
	}
	return out
}

// sectionOf returns the raw lines after the "@section NAME" or "@NAME"
// directive in script output.
func sectionOf(out []byte, name string) ([]byte, bool) {
	for _, d := range parse(out) {
		if d.key+" "+d.arg == "section "+name || d.key+" "+d.arg == name {
			return d.raw, true
		}
	}
	return nil, false
}

func linesWith(out []byte, s string) string {
	var b strings.Builder
	for _, l := range strings.Split(string(out), "\n") {
		if strings.Contains(l, s) {
			fmt.Fprintf(&b, "  %q\n", l)
		}
	}
	return b.String()
}
