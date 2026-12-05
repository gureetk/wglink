package node

import (
	"testing"
)

// Candidate B of the Ubuntu 26.04 notes: probe.sh ran
// "wg show all listen-port 2>/dev/null | raw || true", so where wg couldn't
// list its interfaces the node reported an empty list of WireGuard ports,
// and the plan took the port of wglink's own interface for someone else's.

// TestProbeWGPortsKnown: the probe says whether wg listed its interfaces'
// ports. A list that couldn't be read is unknown, not empty.
func TestProbeWGPortsKnown(t *testing.T) {
	eachShell(t, func(t *testing.T, fresh func(t *testing.T) *env) {
		for _, c := range []struct {
			name  string
			setup func(e *env)
			known bool
			ports int
		}{
			{"no interfaces", func(e *env) {}, true, 0},
			{"two interfaces", func(e *env) { e.WriteStub("listen", "wg-lab\t51820\nwg0\t51830\n") }, true, 2},
			{"wg can't list", func(e *env) {
				e.WriteStub("listen", "wg-lab\t51820\n")
				e.WriteStub("cant-list", "")
			}, false, 0},
			{"no wg", func(e *env) {
				e.WriteStub("listen", "wg-lab\t51820\n")
				e.Uninstall("wg")
			}, false, 0},
		} {
			t.Run(c.name, func(t *testing.T) {
				e := fresh(t)
				c.setup(e)
				f, err := e.n.Probe(ctx, []string{"wg-lab"})
				if err != nil {
					t.Fatal(err)
				}
				if f.WGPortsKnown != c.known || len(f.WGPorts) != c.ports {
					t.Errorf("WGPortsKnown = %v, WGPorts = %v; want %v and %d ports", f.WGPortsKnown, f.WGPorts, c.known, c.ports)
				}
				if c.ports == 2 && (f.WGPorts["wg-lab"] != 51820 || f.WGPorts["wg0"] != 51830) {
					t.Errorf("WGPorts = %v", f.WGPorts)
				}
			})
		}
	})
}

// TestParseProbeWGPorts: only the section makes the ports known.
func TestParseProbeWGPorts(t *testing.T) {
	for _, c := range []struct {
		name, out string
		known     bool
		ports     int
	}{
		{"no section", "@probe 1\n@have wg\n@end\n", false, 0},
		{"an empty section", "@probe 1\n@have wg\n@section wgports\n@end\n", true, 0},
		{"a section with a port", "@probe 1\n@have wg\n@section wgports\n|wg-lab\t51820\n@end\n", true, 1},
		{"another section", "@probe 1\n@have wg\n@section udp\n@end\n", false, 0},
	} {
		f, err := parseProbe([]byte(c.out))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if f.WGPortsKnown != c.known || len(f.WGPorts) != c.ports {
			t.Errorf("%s: WGPortsKnown = %v, WGPorts = %v", c.name, f.WGPortsKnown, f.WGPorts)
		}
	}
}
