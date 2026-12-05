package engine

import (
	"bytes"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
)

// ownSGR matches what Style prints: bold, dim, three colors and reset.
var ownSGR = regexp.MustCompile(`\x1b\[(?:0|1|2|31|32|33)m`)

// TestWritersAreSanitised (CF-11): WritePlan, WriteStatus and
// WriteLocalStatus show every name and message, which can come from nodes
// or the state file, through the sanitiser, with colors on or off; names
// stay on one line.
func TestWritersAreSanitised(t *testing.T) {
	for _, h := range nodetest.Hostile {
		t.Run(h.Name, func(t *testing.T) {
			x := "MARK " + h.Text
			plan := &Plan{
				Networks: []*NetPlan{{Name: x, Iface: x, Subnet: netip.MustParsePrefix("10.99.0.0/24"), Port: 51820,
					Members: []*MemberPlan{{Node: x, Action: Live, Reasons: []string{x}}}}},
				Removals: []*Removal{{Node: x, Iface: x, Reason: x}, {Node: x, Iface: x, Reason: x, Gone: true}},
				Warnings: []string{x},
				Problems: []string{x},
			}
			report := &Report{
				Networks: []*NetReport{{Name: x, Iface: x, Subnet: netip.MustParsePrefix("10.99.0.0/24"), Port: 51820,
					Members: []*MemberReport{{Node: x, State: MemberUp}},
					Links:   []*Link{{A: x, B: x, Health: Health{State: LinkDown, Note: x, RX: 1}}}}},
				Errors: map[string]error{x: errors.New(x)},
			}
			// A peer without a name shows as the start of its key, which
			// Status checks; shortKey sanitises it too, as a second guard.
			local := &LocalReport{Ifaces: []*IfaceReport{{Name: x, Network: x, Up: true,
				Peers: []*PeerReport{{Name: x, Health: Health{State: LinkOK, Note: x}},
					{PublicKey: h.Text, Health: Health{State: LinkOK}},
					{PublicKey: h.Text + "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", Health: Health{State: LinkOK}}}}}}
			for _, color := range []bool{false, true} {
				st := Style{Color: color}
				var b bytes.Buffer
				WritePlan(&b, plan, st)
				WriteStatus(&b, report, st)
				WriteLocalStatus(&b, local, st)
				out := ownSGR.ReplaceAllString(b.String(), "")
				if bad := nodetest.Inert(out, true); bad != "" {
					t.Errorf("color %v: printed %s:\n%q", color, bad, b.String())
				}
				if n := strings.Count(out, "MARK"); n < 15 {
					t.Errorf("color %v: shows the text %d times, want 15 or more:\n%s", color, n, out)
				}
				// Names are on one line: a newline in one shows as "\n".
				if strings.Contains(h.Text, "\n") && strings.Contains(out, "\nEverything is up to date.") {
					t.Errorf("color %v: a name started a line:\n%s", color, out)
				}
			}
		})
	}
}
