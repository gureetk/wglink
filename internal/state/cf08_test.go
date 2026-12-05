package state

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// TestLoadChecksIface (CF-08, carried over from CF-09): the interface name
// in a network's record goes into file names and commands on the nodes.
// Load refuses one that can't be an interface's name, naming the network.
// Before, the first node command that used it failed, and its error said
// neither which network nor which file.
func TestLoadChecksIface(t *testing.T) {
	for _, iface := range []string{"wg/../lab", "wg lab", "wg-lab;reboot", "sixteen-letters-x", "wg\u001b[2Jlab", "wg-läb"} {
		name, _ := json.Marshal(iface)
		st, err := loadJSON(t, fmt.Sprintf(`"lab": {"iface": %s, "subnet": "10.99.0.0/24", "members": {}}`, name))
		if err == nil {
			t.Errorf("Load accepted iface %q: %+v", iface, st.Networks["lab"])
			continue
		}
		if msg := err.Error(); !strings.Contains(msg, "network lab: iface isn't a name an interface can have (1 to 15 letters, digits and _ = + . -)") ||
			!strings.Contains(msg, `run "wglink state rebuild"`) || strings.Contains(msg, "\u001b") {
			t.Errorf("Load's error for iface %q: %q", iface, msg)
		}
		// And it isn't saved.
		bad := New()
		bad.Net("lab").Iface = iface
		if _, err := bad.Write(t.TempDir()); err == nil || !strings.Contains(err.Error(), "network lab: iface") {
			t.Errorf("Write with iface %q: %v", iface, err)
		}
	}
	// Any name wg-quick takes loads: older versions of wglink recorded
	// such names, and no name at all means the default.
	for _, iface := range []string{"", "wg-lab", "wg0", "wg.lab+1", "wg_lab=x", "-x", "fifteen-letters"} {
		if _, err := loadJSON(t, fmt.Sprintf(`"lab": {"iface": %q, "subnet": "10.99.0.0/24", "members": {}}`, iface)); err != nil {
			t.Errorf("Load refused iface %q: %v", iface, err)
		}
	}
}
