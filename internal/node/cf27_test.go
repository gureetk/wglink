package node

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/wgconf"
)

// Tests for CF-27: defaults that failed open. A missing or unreadable value
// from a node must count as "no" or "unknown", never as the answer that
// lets wglink go ahead.

// dropping runs scripts on inner, and from call number from on (counting
// from 1) leaves out every output line that is exactly drop, as a transport
// that cut the output short would.
type dropping struct {
	inner runner.Runner
	drop  string
	from  int
	calls int
}

func (d *dropping) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error) {
	out, err := d.inner.Run(ctx, argv, stdin)
	if d.calls++; d.calls < d.from {
		return out, err
	}
	var kept []string
	for _, l := range strings.SplitAfter(string(out), "\n") {
		if strings.TrimSuffix(l, "\n") != d.drop {
			kept = append(kept, l)
		}
	}
	return []byte(strings.Join(kept, "")), err
}

func (d *dropping) String() string { return "dropping" }

// TestScriptsNeedTheirLastLine: a script call counts as done only if the
// script printed its last line. Confirm and Remove trusted the exit status
// alone, so a transport that exits 0 without running the script (or cut
// its output) made a removal count as done and a change as confirmed. The
// second discovery run wasn't checked for its end marker either. The other
// calls already checked; they are here so that none regresses.
func TestScriptsNeedTheirLastLine(t *testing.T) {
	shell := nodetest.Shell(t)
	nodetest.NeedStubs(t, shell)
	nodetest.NeedStubbedIP(t, shell)
	calls := []struct {
		name string
		last string // the line the script ends with
		from int    // the run of the call whose last line goes
		prep func(t *testing.T, e *env)
		call func(n Node) error
	}{
		{"EnsureKey", "", 1, nil, func(n Node) error { _, _, err := n.EnsureKey(ctx, "wg-lab"); return err }},
		{"RotateKey", "", 1, nil, func(n Node) error { _, err := n.RotateKey(ctx, "wg-lab"); return err }},
		{"SetPSKs", "@stored", 1, nil, func(n Node) error { return n.SetPSKs(ctx, "wg-lab", map[string]string{"nas": pubOf1}) }},
		{"Write", "@section config", 1, withKey, func(n Node) error {
			_, err := n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false)})
			return err
		}},
		{"Confirm", "@confirmed", 1, func(t *testing.T, e *env) {
			withKey(t, e)
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false), Revert: time.Minute}); err != nil {
				t.Fatal(err)
			}
		}, func(n Node) error { return n.Confirm(ctx, "wg-lab") }},
		{"Remove", "@removed", 1, func(t *testing.T, e *env) {
			withKey(t, e)
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false)}); err != nil {
				t.Fatal(err)
			}
		}, func(n Node) error { _, err := n.Remove(ctx, "wg-lab"); return err }},
		{"Forward", "@forwarded", 1, func(t *testing.T, e *env) {
			withKey(t, e)
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: renderedHub(false)}); err != nil {
				t.Fatal(err)
			}
		}, func(n Node) error {
			return n.Forward(ctx, "wg-lab", renderedHub(false), wgconf.Public(renderedHub(false)))
		}},
		{"Probe", "@end", 1, nil, func(n Node) error { _, err := n.Probe(ctx, []string{"wg-lab"}); return err }},
		{"Status", "@end", 1, nil, func(n Node) error { _, err := n.Status(ctx, []string{"wg-lab"}, nil); return err }},
		{"Discover, first run", "@end", 1, pve, func(n Node) error { _, _, err := n.Discover(ctx); return err }},
		{"Discover, second run", "@end", 2, pve, func(n Node) error { _, _, err := n.Discover(ctx); return err }},
	}
	for _, c := range calls {
		t.Run(c.name, func(t *testing.T) {
			if c.from == 1 {
				// A transport that exits 0 and prints nothing.
				if err := c.call(Node{Runner: canned(""), Service: "systemd"}); err == nil {
					t.Error("took empty output from a run that exited 0")
				}
			}
			if c.last == "" {
				return
			}
			// Each run is on a fresh node: Confirm and Remove work once.
			node := func() *env {
				e := setup(t, shell, "systemd")
				if c.prep != nil {
					c.prep(t, e)
				}
				return e
			}
			// Control: the call works with its whole output.
			if err := c.call(node().n); err != nil {
				t.Fatalf("with the whole output: %v", err)
			}
			e := node()
			e.n.Runner = &dropping{inner: e.Fake.Runner(), drop: c.last, from: c.from}
			if err := c.call(e.n); err == nil {
				t.Errorf("took output without %q", c.last)
			}
		})
	}
}

// withKey makes wg-lab's private key on the fake, so that it can be written.
func withKey(t *testing.T, e *env) {
	if _, _, err := e.n.EnsureKey(ctx, "wg-lab"); err != nil {
		t.Fatal(err)
	}
}

func pve(_ *testing.T, e *env) { fakePVE(e) }

// TestProbeUID: probe.sh reports "@uid $(id -u)". Only a plain 0 means
// root: an unreadable or missing value used to become 0, so a node where id
// failed passed the check that wglink runs as root there.
func TestProbeUID(t *testing.T) {
	for _, c := range []struct {
		name, line string
		root       bool
	}{
		{"root", "@uid 0\n", true},
		{"a user", "@uid 1000\n", false},
		{"negative", "@uid -1\n", false},
		{"no line", "", false},
		{"no value", "@uid \n", false},
		{"a word", "@uid root\n", false},
		{"hex", "@uid 0x0\n", false},
		{"too big", "@uid 99999999999999999999\n", false},
		{"two values", "@uid 0 1000\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, err := parseProbe([]byte("@probe 1\n" + c.line + "@end\n"))
			if err != nil {
				t.Fatal(err)
			}
			if root := f.UID == 0; root != c.root {
				t.Errorf("UID %d: root %v, want %v", f.UID, root, c.root)
			}
		})
	}
}

// TestProbeUIDFromScript: the same through probe.sh, with id printing
// nothing, as where it fails, under every shell.
func TestProbeUIDFromScript(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			f := nodetest.New(t, shell, 0)
			f.WriteStub("uid", "")
			facts, err := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}.Probe(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if facts.UID == 0 {
				t.Error("probe took a missing user id for root")
			}
		})
	}
}

// TestPingTimes: status.sh reports a reply's round trip in milliseconds,
// digits and a dot. A time that isn't one, such as NaN, an infinity or a
// negative number, used to become a nonsense duration; the reply is now
// left out, as for a ping line that can't be read.
func TestPingTimes(t *testing.T) {
	target := PingTarget{Iface: "wg-lab", Addr: netip.MustParseAddr("10.99.0.2")}
	for _, c := range []struct {
		time string
		want time.Duration // -1: no reply taken
	}{
		{"0.42", 420 * time.Microsecond},
		{"1", time.Millisecond},
		{"12.5", 12500 * time.Microsecond},
		{"0", 0},
		{"NaN", -1},
		{"nan", -1},
		{"Inf", -1},
		{"+Inf", -1},
		{"-Inf", -1},
		{"infinity", -1},
		{"-1", -1},
		{"-0.5", -1},
		{"+1", -1},
		{"1e3", -1},
		{"0x10", -1},
		{"1e400", -1},
		{"1.2.3", -1},
		{".", -1},
		{"99999999999999999999", -1},
	} {
		t.Run(c.time, func(t *testing.T) {
			s, err := parseStatus([]byte("@now 1\n@ping wg-lab 10.99.0.2 ok " + c.time + "\n@end\n"))
			if err != nil {
				t.Fatal(err)
			}
			p, ok := s.Pings[target]
			switch {
			case c.want < 0 && ok:
				t.Errorf("took a reply in %v", p.RTT)
			case c.want >= 0 && (!ok || !p.OK || p.RTT != c.want):
				t.Errorf("got %+v, %v; want a reply in %v", p, ok, c.want)
			}
		})
	}
	// Controls: no reply, and a reply without a time.
	s, err := parseStatus([]byte("@now 1\n@ping wg-lab 10.99.0.2 fail\n@ping wg-lab 10.99.0.3 ok\n@end\n"))
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := s.Pings[target]; !ok || p.OK {
		t.Errorf("fail: %+v, %v", p, ok)
	}
	if p, ok := s.Pings[PingTarget{Iface: "wg-lab", Addr: netip.MustParseAddr("10.99.0.3")}]; !ok || !p.OK || p.RTT != 0 {
		t.Errorf("ok without a time: %+v, %v", p, ok)
	}
}

// TestProbeReportsSha256sum: probe.sh says whether sha256sum is there, under
// every shell and userland, so that plan can tell "no preshared key" from
// "can't hash one" (see the engine's TestPSKWithoutSha256sum).
func TestProbeReportsSha256sum(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		for _, userland := range nodetest.Userlands() {
			t.Run(name+" "+userland, func(t *testing.T) {
				nodetest.NeedStubs(t, shell)
				f := nodetest.NewIn(t, shell, 0, userland)
				n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
				facts, err := n.Probe(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				if !facts.Have["sha256sum"] {
					t.Errorf("probe doesn't report sha256sum: %v", facts.Have)
				}
				f.Hide("sha256sum")
				if facts, err = n.Probe(ctx, nil); err != nil {
					t.Fatal(err)
				}
				if facts.Have["sha256sum"] {
					t.Error("probe reports a hidden sha256sum")
				}
			})
		}
	}
}
