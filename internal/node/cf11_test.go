package node

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
)

// TestParsedTextIsSanitised (CF-11): every string Probe and Status read
// from a node, names included, has been through sanitize.Line, so it can
// go to a terminal as it is. A newline can't be sent in one: it ends the
// line it is on.
func TestParsedTextIsSanitised(t *testing.T) {
	for _, h := range nodetest.Hostile {
		if strings.Contains(h.Text, "\n") {
			continue
		}
		t.Run(h.Name, func(t *testing.T) {
			// Names can't hold spaces: the node's lines split on them.
			x := "MARK" + strings.ReplaceAll(h.Text, " ", "_")
			probe := strings.Join([]string{
				"@probe 1", "@hostname " + x, "@uid 0", "@os " + x, "@have " + x, "@service none",
				"@managed " + x + " " + x,
				"@section addr", "|2: " + x + "    inet 192.168.1.10/24 scope global " + x,
				"@section route", "|10.1.0.0/16 via 192.168.1.1 dev " + x + " table " + x,
				"@section wgports", "|" + x + "\t51820",
				"@iface " + x, "@pskfile " + x + " " + pskHash, "@pskconf " + x + " " + pskHash,
				"@end", "",
			}, "\n")
			f, err := parseProbe([]byte(probe))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			got = append(got, f.Hostname, f.OS)
			for k := range f.Have {
				got = append(got, k)
			}
			for k, v := range f.Managed {
				got = append(got, k, v)
			}
			for _, a := range f.Addrs {
				got = append(got, a.Iface)
			}
			for _, r := range f.Routes {
				got = append(got, r.Dev, r.Table)
			}
			for k := range f.WGPorts {
				got = append(got, k)
			}
			for k, i := range f.Ifaces {
				got = append(got, k)
				for p := range i.PSKFile {
					got = append(got, p)
				}
				for p := range i.PSKConf {
					got = append(got, p)
				}
			}
			mustBeInert(t, "probe", got, 12)

			status := strings.Join([]string{
				"@now 1",
				"@iface " + x + " up",
				"|(hidden)\t" + pubOf1 + "\t51820\toff",
				"|" + pubOf2 + "\t(none)\t" + x + "\t10.0.0.2/32\t0\t0\t0\toff",
				"@config " + x, "|# Managed by wglink",
				"@ping " + x + " 10.0.0.2 ok 0.5",
				"@end", "",
			}, "\n")
			s, err := parseStatus([]byte(status))
			if err != nil {
				t.Fatal(err)
			}
			got = nil
			for name, st := range s.Ifaces {
				got = append(got, name)
				for _, p := range st.Peers {
					got = append(got, p.Endpoint)
				}
				if st.Config == nil {
					t.Error("the config of an interface with an odd name was lost")
				}
			}
			for p := range s.Pings {
				got = append(got, p.Iface)
			}
			mustBeInert(t, "status", got, 3)
		})
	}
}

// TestDiscoveredTextIsSanitised (CF-11): what Proxmox reports about its
// guests, names, states and the reason a guest's addresses are unknown,
// has been through sanitize.Line when Discover returns it.
func TestDiscoveredTextIsSanitised(t *testing.T) {
	for _, h := range nodetest.Hostile {
		t.Run(h.Name, func(t *testing.T) {
			e := setup(t, nodetest.Shell(t), "none")
			text, _ := json.Marshal("MARK " + h.Text)
			e.WriteStub("pvesh_cluster_status", `[{"type":"node","name":"pve1","local":1}]`)
			e.WriteStub("pvesh_cluster_resources", `[
				{"type":"lxc","vmid":101,"name":`+string(text)+`,"node":"pve1","status":"running"},
				{"type":"lxc","vmid":102,"name":"old","node":"pve1","status":`+string(text)+`},
				{"type":"qemu","vmid":201,"name":"win","node":"pve1","status":"running"}]`)
			e.WriteStub("pvesh_nodes_pve1_lxc_101_interfaces", `[{"name":"eth0","inet":"192.168.1.101/24"}]`)
			// discover.sh sends the first line of what pvesh says.
			e.WriteStub("pvesh_nodes_pve1_qemu_201_agent_network-get-interfaces.err", "MARK "+h.Text+"\n")
			_, guests, err := e.n.Discover(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(guests) != 3 {
				t.Fatalf("guests = %+v", guests)
			}
			mustBeInert(t, "discover", []string{guests[0].Name, guests[1].Status, guests[2].Err}, 3)
		})
	}
}

// mustBeInert fails the test unless there are want strings, each showing
// MARK and holding nothing a terminal acts on. Text with whitespace that
// splits fields, such as a form feed or U+2028, gives fewer.
func mustBeInert(t *testing.T, what string, got []string, want int) {
	t.Helper()
	if len(got) != want && len(got) < want/2 {
		t.Errorf("%s read %d strings, want %d: %q", what, len(got), want, got)
	}
	for _, s := range got {
		if bad := nodetest.Inert(s, false); bad != "" || !strings.Contains(s, "MARK") {
			t.Errorf("%s read %q (%s)", what, s, bad)
		}
	}
}

// pskHash is a preshared key's SHA-256 as a node reports it.
const pskHash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

// TestProbePSKHashes: a node reports its preshared keys by their SHA-256,
// and those hashes can reach the state file (state rebuild records a
// manual node's from its peers). Probe takes only what sha256sum prints,
// 64 lower-case hex digits; anything else counts as no hash. This was an
// optional suggestion of the Stage 1 sign-off.
func TestProbePSKHashes(t *testing.T) {
	for name, hash := range map[string]string{
		"good":              pskHash,
		"upper case":        strings.ToUpper(pskHash),
		"63 digits":         pskHash[:63],
		"65 digits":         pskHash + "0",
		"not hex":           "g" + pskHash[1:],
		"escape as text":    `\x1b[2J` + pskHash[7:],
		"escape byte":       "\x1b" + pskHash[1:],
		"a second word":     pskHash + " MARK",
		"a key, not a hash": "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
	} {
		t.Run(name, func(t *testing.T) {
			probe := "@probe 1\n@uid 0\n@service none\n@iface wg-lab\n@conf managed\n@pskfile nas " + hash + "\n@pskconf nas " + hash + "\n@end\n"
			f, err := parseProbe([]byte(probe))
			if err != nil {
				t.Fatal(err)
			}
			i := f.Ifaces["wg-lab"]
			file, inFile := i.PSKFile["nas"]
			conf, inConf := i.PSKConf["nas"]
			switch {
			case name == "good" && (file != pskHash || conf != pskHash):
				t.Errorf("Probe dropped a good hash: %q, %q", file, conf)
			case name != "good" && (inFile || inConf):
				t.Errorf("Probe took %q as a hash: %q, %q", hash, file, conf)
			}
		})
	}
}
