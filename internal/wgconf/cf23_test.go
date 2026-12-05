package wgconf

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// CF-23: wg-quick reads its own settings in [Interface] (hooks, DNS, Table
// and the like) only when the interface starts, and a live load leaves what
// it did then as it is. The parser knew only the IPv4 forwarding hook, so a
// hand edit that added any other such line compared as "same settings", and
// plan wrote the file back and loaded it live.

func cf23Hub(hooks bool) Interface {
	return Interface{
		Network:    "lab",
		Addresses:  []netip.Prefix{netip.MustParsePrefix("10.99.0.1/24"), netip.MustParsePrefix("fd00::1/64")},
		ListenPort: 51820, Forward: true, ForwardHooks: hooks,
		Peers: []Peer{{Name: "nas", PublicKey: "pub000000000000000000000000000000000000001A=", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")}}},
	}
}

// edited returns i's config with line put after its ListenPort line.
func edited(t *testing.T, i Interface, line string) []byte {
	t.Helper()
	text := string(Render(i))
	out := strings.Replace(text, "ListenPort = 51820\n", "ListenPort = 51820\n"+line+"\n", 1)
	if out == text {
		t.Fatalf("no ListenPort line:\n%s", text)
	}
	return []byte(out)
}

func TestInterfaceLinesWglinkDoesntWrite(t *testing.T) {
	const why = "settings in [Interface] that wglink doesn't write"
	spoke := cf23Hub(false)
	spoke.Forward = false
	v4only := cf23Hub(true)
	v4only.Addresses = v4only.Addresses[:1]
	for _, base := range []struct {
		name string
		i    Interface
	}{{"hub", cf23Hub(false)}, {"spoke", spoke}, {"hub with hooks", cf23Hub(true)}} {
		for _, line := range []string{
			"PreUp = ip rule add from 10.99.0.0/24 table 7",
			"PostUp = iptables -A FORWARD -i %i -j ACCEPT",
			"PostDown = iptables -D FORWARD -i %i -j ACCEPT",
			"DNS = 10.99.0.53",
			"Table = off",
			"SaveConfig = true",
			"FwMark = 0x1234",
			"# a note",
			"postup = echo hi",
		} {
			text := edited(t, base.i, line)
			// As the probe sends it, and whole.
			for form, b := range map[string][]byte{"public": Public(text), "whole": text} {
				have, err := Parse(b)
				if err != nil {
					t.Fatalf("%s + %q (%s): %v", base.name, line, form, err)
				}
				change, reasons := Compare(have, base.i)
				if change != Restart || !slices.Equal(reasons, []string{why}) {
					if form == "whole" && line == "# a note" && change == Same {
						continue // a comment, which Public can't tell from a setting
					}
					t.Errorf("%s + %q (%s): %v %q", base.name, line, form, change, reasons)
				}
			}
		}
	}
	// The IPv6 hook is wglink's only with the IPv4 one and an IPv6 address.
	for name, i := range map[string]Interface{"hub": cf23Hub(false), "spoke": spoke, "hub without IPv6": v4only} {
		have, err := Parse(Public(edited(t, i, "PostUp = "+Forward6Hook)))
		if err != nil {
			t.Fatal(err)
		}
		if change, reasons := Compare(have, i); change != Restart || !slices.Equal(reasons, []string{why}) {
			t.Errorf("%s with the IPv6 hook: %v %q", name, change, reasons)
		}
	}
}

// Lines wglink writes, the private key the node fills in, and lines in a
// [Peer] section, which a live load does take, aren't counted.
func TestInterfaceLinesWglinkWrites(t *testing.T) {
	for name, i := range map[string]Interface{"hub": cf23Hub(false), "hub with hooks": cf23Hub(true)} {
		text := Render(i)
		withKey := strings.Replace(string(text), "[Interface]\n", "[Interface]\nPrivateKey = priv00000000000000000000000000000000000077A=\n", 1)
		for form, b := range map[string][]byte{"rendered": text, "public": Public([]byte(withKey)), "with its key": []byte(withKey)} {
			have, err := Parse(b)
			if err != nil {
				t.Fatal(err)
			}
			if change, reasons := Compare(have, i); change != Same || have.Unwritten != 0 {
				t.Errorf("%s, %s: %v %q, unwritten %d", name, form, change, reasons, have.Unwritten)
			}
		}
		inPeer := strings.Replace(string(text), "AllowedIPs = 10.99.0.2/32\n", "AllowedIPs = 10.99.0.2/32\n# a note\n", 1)
		have, err := Parse(Public([]byte(inPeer)))
		if err != nil {
			t.Fatal(err)
		}
		if change, _ := Compare(have, i); change != Same || Hash([]byte(inPeer)) == Hash(text) {
			t.Errorf("%s, a line in [Peer]: %v", name, change)
		}
	}
}

// The IPv6 forwarding hook taken out of a config that has wg-quick turn
// forwarding on, as an export does: IPv6 forwarding is off from its next
// start on, so the config is written again and restarted. Moving such a
// config to the hub line is live, as before: the node turns forwarding on
// for both families itself.
func TestIPv6HookGone(t *testing.T) {
	hooks := cf23Hub(true)
	text := string(Render(hooks))
	without := strings.Replace(text, "PostUp = "+Forward6Hook+"\n", "", 1)
	if without == text {
		t.Fatalf("no IPv6 hook:\n%s", text)
	}
	have, err := Parse(Public([]byte(without)))
	if err != nil {
		t.Fatal(err)
	}
	if change, reasons := Compare(have, hooks); change != Restart || !slices.Equal(reasons, []string{"IPv6 forwarding hook back"}) {
		t.Errorf("hook gone: %v %q", change, reasons)
	}
	if change, reasons := Compare(have, cf23Hub(false)); change != Live || !slices.Equal(reasons, []string{"forwarding set outside wg-quick"}) {
		t.Errorf("hook gone, to the hub line: %v %q", change, reasons)
	}
	whole, _ := Parse(Public([]byte(text)))
	if change, reasons := Compare(whole, hooks); change != Same || !whole.Forward6Hook {
		t.Errorf("hook there: %v %q", change, reasons)
	}
}
