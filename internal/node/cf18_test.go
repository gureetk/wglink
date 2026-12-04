package node

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gureetk/wglink/internal/runner"
)

// Tests for CF-18: a node's output is bounded, and a section that can't be
// read whole fails instead of ending early.

// TestLongLines: a line too long to read used to end its section quietly,
// so whatever followed it, such as the routes after it, went missing and
// the section looked complete. Now it is an error that names the section.
// A long line that is still under the limit is read, with what follows.
func TestLongLines(t *testing.T) {
	long := strings.Repeat("x", maxLine)  // one byte over, with its newline
	under := strings.Repeat("y", 100<<10) // over bufio's default 64 KiB
	probe := func(section, line, after string) []byte {
		return []byte("@probe 1\n@uid 0\n@section " + section + "\n|" + line + "\n|" + after + "\n@end\n")
	}
	const (
		addr  = "2: eth0    inet 192.168.1.10/24 brd 192.168.1.255 scope global eth0"
		route = "10.1.0.0/16 via 192.168.1.1 dev eth0"
		udp   = "  1: 00000000:CA6C 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 0 2 0000000000000000 0"
		port  = "wg0\t51820"
	)
	for _, tc := range []struct {
		section, after, want string
		got                  func(f *Facts) bool // the line after the long one was read
	}{
		{"addr", addr, "addresses: line 1 is longer than 1024 KiB", func(f *Facts) bool { return len(f.Addrs) == 1 }},
		{"route", route, "routes: line 1 is longer than 1024 KiB", func(f *Facts) bool { return len(f.Routes) == 1 }},
		{"udp", udp, "UDP ports: line 1 is longer than 1024 KiB", func(f *Facts) bool { return len(f.UDPPorts) == 1 }},
		{"wgports", port, "WireGuard ports: line 1 is longer than 1024 KiB", func(f *Facts) bool { return f.WGPorts["wg0"] == 51820 }},
	} {
		t.Run(tc.section+" over the limit", func(t *testing.T) {
			f, err := parseProbe(probe(tc.section, long, tc.after))
			if err == nil || err.Error() != tc.want {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
			if f != nil {
				t.Errorf("returned facts with the error: %+v", f)
			}
		})
		t.Run(tc.section+" under the limit", func(t *testing.T) {
			f, err := parseProbe(probe(tc.section, under, tc.after))
			if err != nil {
				t.Fatal(err)
			}
			if !tc.got(f) {
				t.Errorf("the line after a long one is missing: %+v", f)
			}
		})
	}

	dump := func(peer string) []byte {
		return []byte("@now 1\n@iface wg0 up\n|(hidden)\t" + pubOf1 + "\t51820\toff\n|" + peer + "\n@end\n")
	}
	allowed := strings.Repeat("10.0.0.1/32,", 9000) + "10.0.0.2/32" // 9,001 allowed IPs: about 108 KiB
	peer := pubOf2 + "\t(none)\t(none)\t" + allowed + "\t0\t0\t0\toff"
	t.Run("dump over the limit", func(t *testing.T) {
		huge := pubOf2 + "\t(none)\t(none)\t" + strings.Repeat("10.0.0.1/32,", maxLine/12+1) + "10.0.0.2/32\t0\t0\t0\toff"
		if _, err := parseStatus(dump(huge)); err == nil || err.Error() != "wg0: wg's dump: line 2 is longer than 1024 KiB" {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("dump under the limit", func(t *testing.T) {
		s, err := parseStatus(dump(peer))
		if err != nil {
			t.Fatal(err)
		}
		if st := s.Ifaces["wg0"]; st == nil || len(st.Peers) != 1 || len(st.Peers[0].AllowedIPs) != 9001 {
			t.Errorf("status = %+v", st)
		}
	})
}

// TestOversizedOutput: a node that prints more than wglink keeps, here a
// probe with millions of addresses, fails with an error that says so,
// before its output has all been read, and doesn't hold the call up.
const pubOf2 = "pub000000000000000000000000000000000000002A="

func TestOversizedOutput(t *testing.T) {
	dir := t.TempDir()
	flood := filepath.Join(dir, "flood")
	// Some 42 MB of well-formed probe output, then a minute's sleep: a
	// runner that read it all would wait for the sleep too.
	script := `#!/bin/sh
cat >/dev/null
echo '@probe 1'
echo '@uid 0'
echo '@section addr'
yes '|2: eth0    inet 192.168.1.10/24 scope global eth0' | head -n 800000
echo '@end'
exec sleep 60
`
	if err := os.WriteFile(flood, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	n := Node{Runner: runner.Exec{Prefix: []string{flood}}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	start := time.Now()
	f, err := n.Probe(ctx, []string{"wg0"})
	if !errors.Is(err, runner.ErrOutputLimit) || !strings.Contains(err.Error(), "more than 32 MiB of output") {
		t.Errorf("err = %v, want the output limit", err)
	}
	if f != nil {
		t.Errorf("Probe returned facts: %d addresses", len(f.Addrs))
	}
	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("took %s", took.Round(time.Second))
	}
}
