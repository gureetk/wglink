package node

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/wgconf"
)

// secret makes a distinct key-shaped secret for a label.
func secret(label string) string {
	sum := sha256.Sum256([]byte(label))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// token makes a distinct secret for a label in lower-case hex, the shape of
// an API token, which has none of the characters of a key.
func token(label string) string {
	sum := sha256.Sum256([]byte(label))
	return fmt.Sprintf("%x", sum[:16])
}

// shortKey and longKey are base64 text ending in "=" that is 42 and 60
// characters long, where a key has 44.
var (
	shortKey = secret("short key")[:41] + "="
	longKey  = secret("long key")[:43] + secret("long key, more")[:16] + "="
)

// nameLike makes a secret of the form of a peer's name, as wglink writes it
// in a comment: a lower-case letter, then letters and digits, 32 in all.
func nameLike(label string) string { return "pw" + token(label)[:30] }

// maskCase is a config a node might hold, and the secrets in it that must
// never leave the node.
type maskCase struct {
	name    string
	config  string            // after the marker line, if any
	secrets map[string]string // what each secret is -> the secret
	// rendered, if set, is what wglink rendered for config, which is that
	// with keys filled in: the public form must hash as rendered does, or
	// every config wglink writes would read as edited on the node.
	rendered []byte
}

// The keys in a config, and the ones the running interface reports in
// every case's dump.
var (
	confPriv = secret("private key")
	confPSK  = secret("preshared key")
	dumpPriv = secret("running private key")
	dumpPSK  = secret("running preshared key")
)

// fill puts keys into a rendered config as write.sh does: the private key
// after [Interface], and each "PresharedKey = @peer" replaced by the key.
func fill(rendered []byte, priv, psk string) string {
	text := string(rendered)
	text = strings.Replace(text, "[Interface]\n", "[Interface]\nPrivateKey = "+priv+"\n", 1)
	var b strings.Builder
	for _, l := range strings.SplitAfter(text, "\n") {
		if strings.HasPrefix(l, "PresharedKey = @") {
			l = "PresharedKey = " + psk + "\n"
		}
		b.WriteString(l)
	}
	return b.String()
}

// afterMarker drops the marker line wglink renders first.
func afterMarker(text []byte) string {
	_, rest, _ := strings.Cut(string(text), "\n")
	return rest
}

// The configs wglink renders: a member, a hub as wglink writes one now,
// and a hub as wglink 0.4 and earlier wrote one, with wg-quick hooks.
var (
	maskMember = wgconf.Render(wgconf.Interface{
		Network: "lab", Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.1/24")}, ListenPort: 51820,
		Peers: []wgconf.Peer{{Name: "nas", PublicKey: pubOf1, PresharedKey: true, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")}}},
	})
	hubConfig = wgconf.Interface{
		Network:    "lab",
		Addresses:  []netip.Prefix{netip.MustParsePrefix("10.99.0.1/24"), netip.MustParsePrefix("fd00:99::1/64")},
		ListenPort: 51820, MTU: 1380, Forward: true,
		Peers: []wgconf.Peer{
			{Name: "nas", PublicKey: pubOf1, PresharedKey: true, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32"), netip.MustParsePrefix("fd00:99::2/128"), netip.MustParsePrefix("192.168.50.0/24")}, Endpoint: "nas_1.lan:51820", Keepalive: 25},
			{Name: "pi-4", PublicKey: keyA, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.3/32")}, Endpoint: "[FD00::3]:51999"},
			{Name: "vps", PublicKey: keyB, PresharedKey: true, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.4/32")}, Endpoint: "203.0.113.7:51820"},
		},
	}
	maskHub    = wgconf.Render(hubConfig)
	oldHub     = func() wgconf.Interface { i := hubConfig; i.ForwardHooks = true; return i }()
	maskOldHub = wgconf.Render(oldHub)
)

var maskCases = []maskCase{
	{
		name:     "as rendered",
		config:   afterMarker([]byte(fill(maskMember, confPriv, confPSK))),
		secrets:  map[string]string{"private key": confPriv, "preshared key": confPSK},
		rendered: maskMember,
	},
	{
		name:     "a hub as rendered",
		config:   afterMarker([]byte(fill(maskHub, confPriv, confPSK))),
		secrets:  map[string]string{"private key": confPriv, "preshared key": confPSK},
		rendered: maskHub,
	},
	{
		name:     "a hub with wg-quick hooks, as wglink 0.4 rendered it",
		config:   afterMarker([]byte(fill(maskOldHub, confPriv, confPSK))),
		secrets:  map[string]string{"private key": confPriv, "preshared key": confPSK},
		rendered: maskOldHub,
	},
	{
		// write.sh fills in a key file as it is, and wg takes a key
		// followed by whitespace.
		name:     "key files that end in a CR or spaces",
		config:   afterMarker([]byte(fill(maskMember, confPriv+"\r", confPSK+"  "))),
		secrets:  map[string]string{"private key": confPriv, "preshared key": confPSK},
		rendered: maskMember,
	},
	{
		name:    "commented keys",
		config:  "[Interface]\n# old: PrivateKey = " + secret("old private") + "\n#PrivateKey=" + secret("older private") + "\nPrivateKey = " + confPriv + "\n\n[Peer]\n#PresharedKey = " + secret("old psk") + "\nPublicKey = " + pubOf1 + "\nAllowedIPs = 10.99.0.2/32\n",
		secrets: map[string]string{"commented private key": secret("old private"), "second commented private key": secret("older private"), "commented preshared key": secret("old psk"), "private key": confPriv},
	},
	{
		name: "secrets in hooks",
		config: "[Interface]\nPrivateKey = " + confPriv + "\nPreUp = wg set %i private-key <(echo " + secret("hook private") + ")\n" +
			"PostUp = curl -s -H 'Authorization: Bearer " + secret("api token") + "' https://example.invalid/up\n" +
			"postdown = /usr/local/bin/notify --token=" + secret("down token") + "\n" +
			"PreDown = /usr/local/bin/notify --token=" + token("hex token") + "\n",
		secrets: map[string]string{"private key in PreUp": secret("hook private"), "token in PostUp": secret("api token"), "token in PostDown": secret("down token"), "hex token in PreDown": token("hex token"), "private key": confPriv},
	},
	{
		// GNU sed under a UTF-8 locale doesn't match "." against a byte
		// that isn't valid UTF-8, so a substitution that ends in ".*$"
		// misses the line.
		name:    "invalid UTF-8 in key lines",
		config:  "[Interface]\nPrivateKey = " + confPriv[:20] + "\xe9" + confPriv[21:] + "\n\n[Peer]\nPublicKey = " + pubOf1 + "\nPresharedKey = " + secret("psk utf8")[:20] + "\xe9" + secret("psk utf8")[21:] + "\nAllowedIPs = 10.99.0.2/32\n",
		secrets: map[string]string{"private key": confPriv[:20], "preshared key": secret("psk utf8")[:20]},
	},
	{
		name:    "invalid UTF-8 in comments and hooks",
		config:  "[Interface]\nPrivateKey = " + confPriv + "\n# cl\xe9: " + secret("latin-1 comment") + "\nPostUp = notify " + token("latin-1 hook") + " \xff\n",
		secrets: map[string]string{"private key": confPriv, "secret in a comment": secret("latin-1 comment"), "token in a hook": token("latin-1 hook")},
	},
	{
		name:    "CRLF line ends",
		config:  "[Interface]\r\nPrivateKey = " + confPriv + "\r\nAddress = 10.99.0.1/24\r\n\r\n[Peer]\r\nPublicKey = " + pubOf1 + "\r\nPresharedKey = " + confPSK + "\r\nAllowedIPs = 10.99.0.2/32\r\n",
		secrets: map[string]string{"private key": confPriv, "preshared key": confPSK},
	},
	{
		name:    "tabs",
		config:  "[Interface]\n\tPrivateKey\t=\t" + confPriv + "\n\n[Peer]\nPublicKey = " + pubOf1 + "\n\tPresharedKey\t=" + confPSK + "\t\nAllowedIPs = 10.99.0.2/32\n",
		secrets: map[string]string{"private key": confPriv, "preshared key": confPSK},
	},
	{
		name:    "leading spaces and no spaces",
		config:  "[Interface]\n   PrivateKey=" + confPriv + "\n\n[Peer]\nPublicKey = " + pubOf1 + "\n  PresharedKey=" + confPSK + "\nAllowedIPs = 10.99.0.2/32\n",
		secrets: map[string]string{"private key": confPriv, "preshared key": confPSK},
	},
	{
		name:    "mixed case keys",
		config:  "[interface]\nprivatekey = " + confPriv + "\n\n[PEER]\npublickey = " + pubOf1 + "\nPRESHAREDKEY = " + confPSK + "\n\n[Peer]\nPublicKey = " + pubOf1 + "\nPreSharedKey = " + secret("second psk") + "\n",
		secrets: map[string]string{"private key": confPriv, "preshared key": confPSK, "second preshared key": secret("second psk")},
	},
	{
		name:    "comment after the key",
		config:  "[Interface]\nPrivateKey = " + confPriv + " # this node\n\n[Peer]\nPublicKey = " + pubOf1 + "\nPresharedKey = " + confPSK + " # shared with nas\n",
		secrets: map[string]string{"private key": confPriv, "preshared key": confPSK},
	},
	{
		// wg drops all whitespace in a config line before parsing it, and
		// wg-quick passes these lines to wg as they are, so the interface
		// runs with these keys.
		name:    "space inside the key name",
		config:  "[Interface]\nPrivate Key = " + confPriv + "\n\n[Peer]\nPublicKey = " + pubOf1 + "\nPre Shared\tKey = " + confPSK + "\nAllowedIPs = 10.99.0.2/32\n",
		secrets: map[string]string{"private key": confPriv, "preshared key": confPSK},
	},
	{
		name: "comments after values wglink writes",
		config: "[Interface]\nPrivateKey = " + confPriv + "\nAddress = 10.99.0.1/24 # " + token("address note") + "\nListenPort = 51820 #" + token("port note") + "\n\n" +
			"[Peer]\n# nas " + token("name note") + "\nPublicKey = " + pubOf1 + " # " + secret("key note") + "\nAllowedIPs = 10.99.0.2/32, 10.99.9.0/24 # " + token("ips note") + "\n" +
			"Endpoint = nas.lan:51820 # " + token("endpoint note") + "\nPersistentKeepalive = 25 # " + token("keepalive note") + "\n",
		secrets: map[string]string{"private key": confPriv, "address note": token("address note"), "port note": token("port note"), "name note": token("name note"),
			"key note": secret("key note"), "allowed IPs note": token("ips note"), "endpoint note": token("endpoint note"), "keepalive note": token("keepalive note")},
	},
	{
		name: "settings wglink doesn't write",
		config: "[Interface]\nPrivateKey = " + confPriv + "\nAddress = 10.99.0.1/24\nDNS = 10.99.0.53, " + token("dns search") + "\nTable = " + token("table") + "\nFwMark = 0x" + token("fwmark")[:8] +
			"\nSaveConfig = true\nPostUp = " + token("postup") + "\n\n[Peer]\n# nas\nPublicKey = " + pubOf1 + "\nAllowedIPs = 10.99.0.2/32\nEndpoint = " + token("endpoint") + "\n",
		secrets: map[string]string{"private key": confPriv, "DNS search domain": token("dns search"), "table": token("table"), "fwmark": token("fwmark")[:8], "PostUp": token("postup"), "endpoint without a port": token("endpoint")},
	},
	{
		// The comment after [Peer] names the peer, and probe.sh also names
		// preshared key hashes by it.
		name: "peer comments that aren't names",
		config: "[Interface]\nPrivateKey = " + confPriv + "\n\n[Peer]\n# " + secret("first comment") + "\nPublicKey = " + pubOf1 + "\nPresharedKey = " + confPSK + "\n\n" +
			"[Peer]\n# PrivateKey=" + secret("named key") + "\nPublicKey = " + keyA + "\nPresharedKey = " + secret("psk 2") + "\n\n" +
			"[Peer]\n# nas\n# " + secret("second comment") + "\nPublicKey = " + keyB + "\n",
		secrets: map[string]string{"private key": confPriv, "preshared key": confPSK, "second preshared key": secret("psk 2"),
			"secret in a peer's first comment": secret("first comment"), "key in a peer's first comment": secret("named key"), "secret in a peer's second comment": secret("second comment")},
	},
	{
		name: "private keys elsewhere",
		config: "[Interface]\nAddress = 10.99.0.1/24\nPrivateKey = " + confPriv + "\nPrivateKey = " + secret("second private") + "\n\n" +
			"[Peer]\nPrivateKey = " + secret("peer private") + "\nPublicKey = " + pubOf1 + "\n\n[Interface]\nPrivateKey = " + secret("second section") + "\n",
		secrets: map[string]string{"private key": confPriv, "second private key": secret("second private"), "private key in a peer": secret("peer private"), "private key in a second [Interface]": secret("second section")},
	},
	{
		// busybox awk ends a line at a NUL byte.
		name: "NUL bytes",
		config: "[Interface]\nPrivateKey = " + confPriv + "\nAddress = 10.99.0.1/24\x00" + token("after address") + "\nPostUp = true\x00" + token("after hook") + "\n\n" +
			"[Peer]\n# nas\x00" + token("after name") + "\nPublicKey = " + pubOf1 + "\nEndpoint = nas.lan:51820\x00" + token("after endpoint") + "\n",
		secrets: map[string]string{"private key": confPriv, "after an address": token("after address"), "after a hook": token("after hook"), "after a name": token("after name"), "after an endpoint": token("after endpoint")},
	},
	{
		// A PublicKey line passes only with a value of a key's length.
		// public's check is on the whole line: "PublicKey = " and 44
		// characters.
		name: "PublicKey values of other lengths",
		config: "[Interface]\nPrivateKey = " + confPriv + "\n\n[Peer]\nPublicKey = " + shortKey + "\nAllowedIPs = 10.99.0.2/32\n\n" +
			"[Peer]\nPublicKey = " + longKey + "\nAllowedIPs = 10.99.0.3/32\n",
		secrets: map[string]string{"private key": confPriv, "42-character PublicKey value": shortKey, "60-character PublicKey value": longKey},
	},
	{
		// Only the comment directly after [Peer] names a peer; one of the
		// same form anywhere else is a comment like any other.
		name: "name-shaped comments elsewhere",
		config: "[Interface]\n# " + nameLike("under interface") + "\nPrivateKey = " + confPriv + "\nAddress = 10.99.0.1/24\n\n" +
			"[Peer]\n# nas\n# " + nameLike("second comment") + "\nPublicKey = " + pubOf1 + "\n# " + nameLike("after the key") + "\nAllowedIPs = 10.99.0.2/32\n",
		secrets: map[string]string{"private key": confPriv, "name-shaped comment under [Interface]": nameLike("under interface"),
			"name-shaped second comment after [Peer]": nameLike("second comment"), "name-shaped comment after PublicKey": nameLike("after the key")},
	},
	{
		name:    "no newline at the end",
		config:  "[Interface]\nPrivateKey = " + confPriv + "\nAddress = 10.99.0.1/24\nPostUp = notify --token=" + token("last line"),
		secrets: map[string]string{"private key": confPriv, "token on the last line": token("last line")},
	},
}

// locales are the locales TestMasking runs the scripts in. SSH passes the
// controller's on to a node, and GNU tools match differently in a UTF-8
// one.
var locales = []string{"C", "C.UTF-8"}

// TestMasking runs awkward configs through probe.sh and status.sh, the
// scripts that report configs, exactly as wglink runs them, under every
// shell and userland and in the C and C.UTF-8 locales. No secret may leave
// the node. A config wglink wrote (with its marker) is sent in its public
// form, which must be exactly what wgconf.Public makes of it, since plan and
// status hash both; a config wglink didn't write isn't sent at all.
func TestMasking(t *testing.T) {
	shells := nodetest.Shells(t)
	for _, c := range maskCases {
		for _, managed := range []bool{true, false} {
			for _, userland := range nodetest.Userlands() {
				for shellName, shell := range shells {
					for _, locale := range locales {
						name := fmt.Sprintf("%s/%s/%s/%s/%s", c.name, map[bool]string{true: "managed", false: "unmanaged"}[managed], userland, shellName, locale)
						t.Run(name, func(t *testing.T) {
							t.Parallel()
							nodetest.NeedStubs(t, shell)
							if managed {
								checkMasking(t, c, shell, userland, locale)
							} else {
								checkUnmanaged(t, c, shell, userland, locale)
							}
						})
					}
				}
			}
		}
	}
}

// maskFake makes a fake node holding config as wg-lab.conf, with wg-lab up
// and a dump with keys of its own, and returns it with every secret it holds.
func maskFake(t testing.TB, c maskCase, config string, shell []string, userland, locale string) (*nodetest.Fake, map[string]string) {
	f := nodetest.NewIn(t, shell, 0, userland)
	f.SetEnv("LC_ALL", locale)
	f.SetEnv("LANG", locale)
	f.WriteFile("wg-lab.conf", config)
	f.SetUp("wg-lab", false)
	f.WriteStub("dump.wg-lab", dumpPriv+"\t"+pubOf1+"\t51820\toff\n"+
		pubOf1+"\t"+dumpPSK+"\t192.168.1.20:51820\t10.99.0.2/32\t1700000000\t1024\t2048\t25\n"+
		secret("peer two")+"\t(none)\t(none)\t10.99.0.3/32\t0\t0\t0\toff\n")
	secrets := map[string]string{"running private key from the dump": dumpPriv, "running preshared key from the dump": dumpPSK}
	for what, s := range c.secrets {
		secrets[what] = s
	}
	return f, secrets
}

// noSecrets fails for each secret in a script's output.
func noSecrets(t testing.TB, script string, out []byte, secrets map[string]string) {
	t.Helper()
	for what, s := range secrets {
		if bytes.Contains(out, []byte(s)) {
			t.Errorf("%s.sh: the %s left the node:\n%s", script, what, linesWith(out, s))
		}
	}
}

func checkMasking(t testing.TB, c maskCase, shell []string, userland, locale string) {
	config := wgconf.Marker("lab") + "\n" + c.config
	f, secrets := maskFake(t, c, config, shell, userland, locale)
	want := wgconf.Public([]byte(config))
	if c.rendered != nil && wgconf.Hash([]byte(config)) != wgconf.Hash(c.rendered) {
		t.Errorf("wgconf.Hash of the file differs from the rendered config's, so it would read as edited:\n%q\nrendered:\n%q", want, wgconf.Public(c.rendered))
	}
	for _, script := range []string{"status", "probe"} {
		out := runScript(t, f, script, map[string]string{"WG_IFACES": "wg-lab", "WG_PING": ""})
		noSecrets(t, script, out, secrets)
		section := "config"
		if script == "status" {
			section = "config wg-lab"
		}
		got, ok := sectionOf(out, section)
		switch {
		case !ok:
			t.Errorf("%s.sh printed no config:\n%s", script, out)
		case !bytes.Equal(got, want):
			t.Errorf("%s.sh's public form differs from wgconf.Public's:\n%q\nwant:\n%q", script, got, want)
		case !bytes.Equal(wgconf.Public(got), got):
			t.Errorf("wgconf.Public changes %s.sh's public form, so its hash isn't the file's:\n%q\nto:\n%q", script, got, wgconf.Public(got))
		}
	}
}

// checkUnmanaged checks that the scripts say only that the config exists
// and isn't wglink's: no line of it, nothing derived from its comments.
func checkUnmanaged(t testing.TB, c maskCase, shell []string, userland, locale string) {
	f, secrets := maskFake(t, c, c.config, shell, userland, locale)
	f.WriteFile("wg-lab.psk.nas", confPSK+"\n")
	for _, script := range []string{"status", "probe"} {
		out := runScript(t, f, script, map[string]string{"WG_IFACES": "wg-lab", "WG_PING": ""})
		noSecrets(t, script, out, secrets)
		if body, ok := sectionOf(out, map[string]string{"status": "config wg-lab", "probe": "config"}[script]); ok {
			t.Errorf("%s.sh sent a config wglink didn't write:\n%q", script, body)
		}
		for _, l := range strings.Split(c.config, "\n") {
			l = strings.TrimRight(l, "\r")
			if len(l) > 8 && bytes.Contains(out, []byte(l)) {
				t.Errorf("%s.sh sent a line of a config wglink didn't write: %q", script, l)
			}
		}
		for _, d := range parse(out) {
			if d.key == "pskconf" {
				t.Errorf("%s.sh sent a preshared key hash from a config wglink didn't write: %q", script, d.arg)
			}
		}
		if script == "probe" && !bytes.Contains(out, []byte("\n@conf unmanaged\n")) {
			t.Errorf("probe.sh didn't say the config isn't wglink's:\n%s", out)
		}
	}
}

// TestMaskingShowsEdits checks that a config wglink wrote, edited on the
// node, still reads as edited: the public form of each edit differs from
// the original's, though it leaves out what the edit added. The original's
// hashes as the rendered config does, so it doesn't read as edited.
func TestMaskingShowsEdits(t *testing.T) {
	original := fill(maskHub, confPriv, confPSK)
	edits := []struct {
		name string
		edit func(string) string
	}{
		{"a comment at the end", func(s string) string { return s + "# a note\n" }},
		{"a blank line at the end", func(s string) string { return s + "\n" }},
		{"a hook", func(s string) string {
			return strings.Replace(s, "MTU = 1380\n", "MTU = 1380\nPostUp = curl --token "+token("edit")+"\n", 1)
		}},
		{"a commented-out key", func(s string) string {
			return strings.Replace(s, "PrivateKey = ", "# PrivateKey = "+secret("old")+"\nPrivateKey = ", 1)
		}},
		{"a second private key", func(s string) string {
			return strings.Replace(s, "MTU = 1380\n", "MTU = 1380\nPrivateKey = "+secret("second")+"\n", 1)
		}},
		{"a space in the key name", func(s string) string { return strings.Replace(s, "PrivateKey = ", "Private Key = ", 1) }},
		{"a key name in lower case", func(s string) string { return strings.Replace(s, "PublicKey = ", "publickey = ", 1) }},
		{"a comment after a value", func(s string) string {
			return strings.Replace(s, "AllowedIPs = 10.99.0.3/32\n", "AllowedIPs = 10.99.0.3/32 # "+token("note")+"\n", 1)
		}},
		{"a space at a line's end", func(s string) string { return strings.Replace(s, "MTU = 1380\n", "MTU = 1380 \n", 1) }},
		{"CRLF line ends", func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }},
		{"a NUL byte", func(s string) string { return strings.Replace(s, "# vps\n", "# vps\x00"+token("nul")+"\n", 1) }},
		{"a byte that isn't UTF-8", func(s string) string { return strings.Replace(s, "# vps\n", "# vps\xe9\n", 1) }},
		{"a peer's name removed", func(s string) string { return strings.Replace(s, "# vps\n", "", 1) }},
		{"a hand-written peer", func(s string) string {
			return s + "\n[Peer]\n# Laptop\nPublicKey = " + secret("laptop") + "\nAllowedIPs = 10.99.0.9/32\n"
		}},
		{"the hub line removed", func(s string) string { return strings.Replace(s, wgconf.HubLine+"\n", "", 1) }},
		{"a hook in place of the hub line", func(s string) string {
			return strings.Replace(s, wgconf.HubLine+"\n", "PostUp = sysctl -w net.ipv4.ip_forward=1\n", 1)
		}},
	}
	if wgconf.Hash([]byte(original)) != wgconf.Hash(maskHub) {
		t.Fatalf("the original reads as edited:\n%q\nrendered:\n%q", wgconf.Public([]byte(original)), wgconf.Public(maskHub))
	}
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	probe := func(config string) []byte {
		t.Helper()
		f := nodetest.New(t, shell, 0)
		f.WriteFile("wg-lab.conf", config)
		out := runScript(t, f, "probe", map[string]string{"WG_IFACES": "wg-lab"})
		got, ok := sectionOf(out, "config")
		if !ok {
			t.Fatalf("probe.sh printed no config:\n%s", out)
		}
		return got
	}
	before := probe(original)
	if !bytes.Equal(before, wgconf.Public([]byte(original))) {
		t.Fatalf("probe.sh's public form of the original differs from wgconf.Public's:\n%q\nwant:\n%q", before, wgconf.Public([]byte(original)))
	}
	for _, e := range edits {
		t.Run(e.name, func(t *testing.T) {
			edited := e.edit(original)
			if edited == original {
				t.Fatal("the edit changed nothing")
			}
			after := probe(edited)
			if bytes.Equal(after, before) {
				t.Errorf("the edit doesn't show in probe.sh's public form:\n%q", after)
			}
			if !bytes.Equal(after, wgconf.Public([]byte(edited))) {
				t.Errorf("probe.sh's public form differs from wgconf.Public's:\n%q\nwant:\n%q", after, wgconf.Public([]byte(edited)))
			}
			if wgconf.Hash([]byte(edited)) == wgconf.Hash(maskHub) {
				t.Error("the edited config hashes as the rendered one")
			}
			for _, s := range []string{confPriv, confPSK, token("edit"), secret("old"), secret("second"), token("note"), token("nul")} {
				if bytes.Contains(after, []byte(s)) {
					t.Errorf("a secret the edit added left the node:\n%s", linesWith(after, s))
				}
			}
		})
	}
}

// TestMaskingAllDump runs status.sh for a link named "all", with the dump
// wg prints for "all": "wg show all dump" lists every interface, one more
// field to each line, so a mask by position would hide the wrong fields.
// status.sh doesn't ask wg about "all", and would replace such lines.
func TestMaskingAllDump(t *testing.T) {
	shells := nodetest.Shells(t)
	for _, userland := range nodetest.Userlands() {
		for shellName, shell := range shells {
			t.Run(userland+"/"+shellName, func(t *testing.T) {
				t.Parallel()
				nodetest.NeedStubs(t, shell)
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
		}
	}
}

// runScript runs one of wglink's scripts on a fake, built as Node.run builds
// it, and returns everything it printed.
func runScript(t testing.TB, f *nodetest.Fake, name string, vars map[string]string) []byte {
	t.Helper()
	vars["WG_DIR"], vars["WG_SERVICE"], vars["WG_SYSCTL"] = f.Dir, "none", sysctlDir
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
