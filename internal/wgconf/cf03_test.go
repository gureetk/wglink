package wgconf

import (
	"net/netip"
	"regexp"
	"strings"
	"testing"
)

// CF-03: Public keeps only the lines wglink writes, in the form it writes
// them, and puts HiddenLine in place of every other line.

// oldPublic is Public as it was before CF-03, when it masked key lines and
// kept the rest. Configs wglink writes must hash the same under both, so
// the hashes in state files written before still match.
func oldPublic(text []byte) []byte {
	priv := regexp.MustCompile(`(?im)^[ \t]*PrivateKey[ \t]*=.*\n?`)
	psk := regexp.MustCompile(`(?im)^([ \t]*PresharedKey[ \t]*=).*$`)
	return psk.ReplaceAll(priv.ReplaceAll(text, nil), []byte("$1 (set)"))
}

// rendered lists configs as wglink renders them, for every setting it
// writes.
func renderedConfigs() map[string][]byte {
	hub := Interface{
		Network:    "lab-2",
		Addresses:  []netip.Prefix{pfx("10.99.0.1/24"), pfx("fd00:99::1/64")},
		ListenPort: 51820, MTU: 1380, Forward: true,
		Peers: []Peer{
			{Name: "nas", PublicKey: keyNas, PresharedKey: true, AllowedIPs: []netip.Prefix{pfx("10.99.0.2/32"), pfx("fd00:99::2/128"), pfx("192.168.50.0/24"), pfx("::ffff:10.1.2.3/128")}, Endpoint: "nas_1.Lab.example:51820", Keepalive: 25},
			{Name: "pi-4", PublicKey: keyCt101, AllowedIPs: []netip.Prefix{pfx("10.99.0.3/32")}, Endpoint: "[FD00::3]:51999"},
			{Name: "v", PublicKey: "a+b/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", AllowedIPs: []netip.Prefix{pfx("10.99.0.4/32")}, Endpoint: "203.0.113.7:1"},
		},
	}
	old := hub
	old.ForwardHooks = true
	v6 := Interface{Network: "x", Addresses: []netip.Prefix{pfx("fd00::1/64")}}
	return map[string][]byte{
		"member":                  Render(example()),
		"hub":                     Render(hub),
		"hub with wg-quick hooks": Render(old),
		"IPv6 only, no port":      Render(v6),
		"no peers":                Render(Interface{Network: "lab", Addresses: []netip.Prefix{pfx("10.0.0.1/24")}, ListenPort: 1}),
	}
}

func TestPublicKeepsWhatWglinkWrites(t *testing.T) {
	for name, text := range renderedConfigs() {
		t.Run(name, func(t *testing.T) {
			want := string(oldPublic(text)) // the same text, keys masked
			got := string(Public(text))
			if got != want {
				t.Errorf("Public changed what wglink writes:\n%s\nwant:\n%s", got, want)
			}
			if strings.Contains(got, HiddenLine) {
				t.Errorf("Public hid a line wglink writes:\n%s", got)
			}
			if Hash(text) != Hash(oldPublic(text)) {
				t.Error("the hash differs from the one wglink recorded before CF-03")
			}
			if got := string(Public([]byte(got))); got != want {
				t.Errorf("Public changes its own output:\n%s", got)
			}
		})
	}
}

// TestPublicLines puts single lines where wglink writes such lines and
// checks what Public makes of each.
func TestPublicLines(t *testing.T) {
	const head = "# Managed by wglink (network lab). Edits here are replaced on the next apply.\n[Interface]\n"
	const peer = "\n[Peer]\n# nas\n"
	for _, c := range []struct {
		name, before, line, after, want string
	}{
		// What wglink writes, kept.
		{"address", head, "Address = 10.0.0.1/24, fd00::1/64", "", "Address = 10.0.0.1/24, fd00::1/64"},
		{"port", head, "ListenPort = 51820", "", "ListenPort = 51820"},
		{"MTU", head, "MTU = 1420", "", "MTU = 1420"},
		{"hub line", head, HubLine, "", HubLine},
		{"IPv4 hook", head, "PostUp = " + ForwardHook, "", "PostUp = " + ForwardHook},
		{"IPv6 hook", head, "PostUp = " + Forward6Hook, "", "PostUp = " + Forward6Hook},
		{"public key", head + peer, "PublicKey = " + keyNas, "", "PublicKey = " + keyNas},
		{"allowed IPs", head + peer, "AllowedIPs = 10.0.0.2/32, 192.168.0.0/16", "", "AllowedIPs = 10.0.0.2/32, 192.168.0.0/16"},
		{"DNS endpoint", head + peer, "Endpoint = nas-1.example.org:51820", "", "Endpoint = nas-1.example.org:51820"},
		{"IPv6 endpoint", head + peer, "Endpoint = [fd00::2]:51820", "", "Endpoint = [fd00::2]:51820"},
		{"keepalive", head + peer, "PersistentKeepalive = 25", "", "PersistentKeepalive = 25"},
		{"peer name", head + "\n[Peer]\n", "# pi-4", "", "# pi-4"},
		{"blank", head, "", "", ""},
		// Keys, removed or masked.
		{"private key", "[Interface]\n", "PrivateKey = SECRET", "", "-"},
		{"private key and more", "[Interface]\n", "PrivateKey = SECRET # note", "", "-"},
		{"preshared key", head + peer, "PresharedKey = SECRET", "", "PresharedKey = (set)"},
		{"preshared key placeholder", head + peer, "PresharedKey = @nas", "", "PresharedKey = (set)"},
		{"preshared key and more", head + peer, "PresharedKey = SECRET\r", "", "PresharedKey = (set)"},
		// Anything else, hidden.
		{"private key further down", head + "Address = 10.0.0.1/24\n", "PrivateKey = SECRET", "", HiddenLine},
		{"private key in a peer", head + peer, "PrivateKey = SECRET", "", HiddenLine},
		{"key name with a space", "[Interface]\n", "Private Key = SECRET", "", HiddenLine},
		{"key name in lower case", "[Interface]\n", "privatekey = SECRET", "", HiddenLine},
		{"no spaces", "[Interface]\n", "PrivateKey=SECRET", "", HiddenLine},
		{"leading space", "[Interface]\n", " PrivateKey = SECRET", "", HiddenLine},
		{"preshared key in lower case", head + peer, "presharedkey = SECRET", "", HiddenLine},
		{"commented key", "[Interface]\n", "# PrivateKey = SECRET", "", HiddenLine},
		{"comment", head, "# SECRET", "", HiddenLine},
		{"comment like a name, not after [Peer]", head, "# secret", "", HiddenLine},
		{"second comment after [Peer]", head + peer, "# secret", "", HiddenLine},
		{"long name", head + "\n[Peer]\n", "# a" + strings.Repeat("b", 32), "", HiddenLine},
		{"name with a capital", head + "\n[Peer]\n", "# Nas", "", HiddenLine},
		{"hook", head, "PostUp = curl SECRET", "", HiddenLine},
		{"hook after the forwarding one", head, "PostUp = " + ForwardHook + "; curl SECRET", "", HiddenLine},
		{"DNS", head, "DNS = 10.0.0.53", "", HiddenLine},
		{"comment after an address", head, "Address = 10.0.0.1/24 # SECRET", "", HiddenLine},
		{"address with a word", head, "Address = 10.0.0.1/24, secret", "", HiddenLine},
		{"address without a prefix length", head, "Address = 10.0.0.1", "", HiddenLine},
		{"space at the end", head, "ListenPort = 51820 ", "", HiddenLine},
		{"port with a word", head, "ListenPort = 51820x", "", HiddenLine},
		{"short public key", head + peer, "PublicKey = AAAA=", "", HiddenLine},
		{"public key and a comment", head + peer, "PublicKey = " + keyNas + " # SECRET", "", HiddenLine},
		{"placeholder key", head + peer, "PublicKey = (new key for nas)", "", HiddenLine},
		{"endpoint without a port", head + peer, "Endpoint = secret", "", HiddenLine},
		{"endpoint with a comment", head + peer, "Endpoint = nas:1 #x", "", HiddenLine},
		{"CR at the end", head, "MTU = 1420\r", "", HiddenLine},
		{"section with a CR", "", "[Interface]\r", "", HiddenLine},
		{"section in lower case", "", "[interface]", "", HiddenLine},
		{"byte that isn't UTF-8", head, "# \xe9", "", HiddenLine},
		{"NUL", head, "MTU = 1420\x00SECRET", "", HiddenLine},
		{"marker further down", head, "# Managed by wglink (network lab). Edits here are replaced on the next apply.", "", HiddenLine},
		{"hidden line", head, HiddenLine, "", HiddenLine},
	} {
		t.Run(c.name, func(t *testing.T) {
			text := c.before + c.line + "\n" + c.after
			want := string(Public([]byte(c.before))) + c.want + "\n"
			if c.want == "-" {
				want = string(Public([]byte(c.before)))
			}
			want += string(Public([]byte(c.after)))
			if got := string(Public([]byte(text))); got != want {
				t.Errorf("Public(%q):\n%q\nwant:\n%q", c.line, got, want)
			}
		})
	}
}

// TestPublicFirstLine: the first line may be the marker or the first line
// of an export, and nothing else of the kind.
func TestPublicFirstLine(t *testing.T) {
	for line, kept := range map[string]bool{
		Marker("lab"): true,
		Marker("a-1"): true,
		"# Exported by wglink for phone (network lab). wglink can't update this copy;":         true,
		"# Managed by wglink (network lab). Edits here are replaced on the next apply. SECRET": false,
		"# Managed by wglink (network Lab). Edits here are replaced on the next apply.":        false,
		"# Managed by wglink (network lab)":                                                    false,
		"# Managed by wglink":                                                                  false,
		"# Exported by wglink for phone (network lab). wglink can't update this copy; SECRET":  false,
		"# export again when wglink plan says so.":                                             true,
		"# Hub: wglink turns on forwarding for this interface, outside wg-quick.":              true,
		"# SECRET": false,
	} {
		want := line + "\n"
		if !kept {
			want = HiddenLine + "\n"
		}
		if got := string(Public([]byte(line + "\n"))); got != want {
			t.Errorf("Public(%q) = %q, want %q", line, got, want)
		}
	}
}

// TestPublicLineEnds: every line Public prints ends in a newline, also
// the last when the file's doesn't, as awk prints lines in lib.sh.
func TestPublicLineEnds(t *testing.T) {
	for in, want := range map[string]string{
		"":                            "",
		"\n":                          "\n",
		"[Peer]":                      "[Peer]\n",
		"[Peer]\n# nas":               "[Peer]\n# nas\n",
		"PostUp = x":                  HiddenLine + "\n",
		"[Peer]\n\n\n":                "[Peer]\n\n\n",
		"\x00":                        HiddenLine + "\n",
		"[Interface]\nPrivateKey = K": "[Interface]\n",
	} {
		if got := string(Public([]byte(in))); got != want {
			t.Errorf("Public(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestHiddenLinesNameNoPeer: a hidden line after [Peer] doesn't become the
// peer's name when the public form is parsed.
func TestHiddenLinesNameNoPeer(t *testing.T) {
	i, err := Parse(Public([]byte(Marker("lab") + "\n[Interface]\nAddress = 10.0.0.1/24\n\n[Peer]\n# Laptop\n# nas\nPublicKey = " + keyNas + "\n")))
	if err != nil {
		t.Fatal(err)
	}
	if len(i.Peers) != 1 || i.Peers[0].Name != "" || i.Peers[0].PublicKey != keyNas {
		t.Errorf("peers = %+v", i.Peers)
	}
}
