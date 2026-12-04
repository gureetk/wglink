package engine

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/gureetk/wglink/internal/knownfail"
	"github.com/gureetk/wglink/internal/state"
)

// TestRebuildIPv6First is a red test for CF-09: rebuild records the first
// Address of a member's config as the network's IPv4 subnet, whatever its
// family. A hand edit (or a hostile node) that puts the IPv6 address first
// saves an IPv6 subnet there, and with no pinned subnet every later plan
// panics in the allocator.
func TestRebuildIPv6First(t *testing.T) {
	// Today rebuild records the IPv6 subnet and address in the IPv4
	// fields, and the next plan panics in the allocator.
	want := knownfail.Message("rebuild recorded").OrPanic("As4 called on IPv6 address")
	knownfail.Run(t, "CF-09", 1, want, func(t testing.TB) {
		yaml := base + "  lab: {ipv6: auto, members: [pve1, nas, pi]}\n"
		l := newLab(t, "pve1", "nas", "pi")
		l.apply(yaml, Options{})
		conf := l.conf("pve1", "wg-lab")
		edited := regexp.MustCompile(`(?m)^Address = (\S+), (\S+)$`).ReplaceAllString(conf, "Address = $2, $1")
		if edited == conf {
			t.Fatalf("no Address line with two addresses:\n%s", l.public("pve1"))
		}
		l.fakes["pve1"].WriteFile("wg-lab.conf", edited)
		os.Remove(filepath.Join(l.dir, state.FileName))
		if _, err := l.session(yaml).Rebuild(ctx, nil); err != nil {
			t.Logf("rebuild: %v", err)
		}
		st, err := state.Load(l.dir)
		if err != nil {
			t.Fatalf("rebuild saved a state file that doesn't load: %v", err)
		}
		if lab := st.Networks["lab"]; lab != nil {
			if lab.Subnet.IsValid() && !lab.Subnet.Addr().Is4() {
				t.Errorf("rebuild recorded %s as lab's IPv4 subnet", lab.Subnet)
			}
			for name, m := range lab.Members {
				if m.IP.IsValid() && !m.IP.Is4() {
					t.Errorf("rebuild recorded %s as %s's IPv4 address", m.IP, name)
				}
			}
		}
		// Whatever was recorded, plan must not fall over.
		if _, err := l.session(yaml).Plan(ctx, Options{}); err != nil {
			t.Logf("plan: %v", err)
		}
	})
}
