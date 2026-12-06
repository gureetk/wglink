package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMemberCommentsThroughTheCommands: CF-25's failure scenario. "wglink
// ip lab nas .10" on a list of members with comments kept none of them,
// and once every member was automatic again the map went back to a list.
func TestMemberCommentsThroughTheCommands(t *testing.T) {
	dir := t.TempDir()
	yaml := `version: 1
nodes:
  pve1: {ssh: pve1}
  nas: {ssh: nas}
  pi: {ssh: pi}
networks:
  lab:
    members:
      - pve1 # the big one
      - nas # storage
      - pi # garage
`
	if err := os.WriteFile(filepath.Join(dir, "wglink.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	read := func() string {
		b, err := os.ReadFile(filepath.Join(dir, "wglink.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	wg(t, dir, "ip", "lab", "nas", ".10")
	wg(t, dir, "routes", "lab", "pi", "192.168.50.0/24")
	got := read()
	for _, want := range []string{"pve1: auto # the big one", `nas: ".10" # storage`, "pi: {routes: [192.168.50.0/24]} # garage"} {
		if !strings.Contains(got, want) {
			t.Errorf("after ip and routes, lacks %q:\n%s", want, got)
		}
	}
	// nas gets routes and loses them: its address is left as it was.
	wg(t, dir, "routes", "lab", "nas", "192.168.60.0/24")
	if got := read(); !strings.Contains(got, `nas: {ip: ".10", routes: [192.168.60.0/24]} # storage`) {
		t.Errorf("after routes for nas:\n%s", got)
	}
	wg(t, dir, "routes", "lab", "nas")
	if got := read(); !strings.Contains(got, "      nas: \".10\" # storage\n") {
		t.Errorf("after nas's routes cleared:\n%s", got)
	}
	wg(t, dir, "routes", "lab", "pi")
	wg(t, dir, "ip", "lab", "nas", "auto")
	wg(t, dir, "net", "leave", "lab", "pve1")
	got = read()
	for _, want := range []string{"      nas: auto # storage\n", "      pi: auto # garage\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("after routes cleared, ip auto and leave, lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "members: [") || strings.Contains(got, "the big one") {
		t.Errorf("after leave:\n%s", got)
	}
}
