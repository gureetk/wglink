package state

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

// TestParseAndUnreadable: Parse's error says what is wrong with the file,
// and Read and Load add what to do about it, which "state rebuild" itself
// has no use for.
func TestParseAndUnreadable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	const hint = `; correct it, or run "wglink state rebuild", which keeps the file under another name and puts a new one together from the nodes`
	for content, want := range map[string]string{
		`{"version": 1, "networks": {"lab": null}}`: path + ": network lab: null instead of a network",
		`{"version": 3, "networks": {}}`:            path + ": unsupported version 3 (this wglink reads version 1; a newer wglink may have written the file)",
		`{"version": 1,`:                            path + ": unexpected EOF",
		``:                                          path + ": EOF",
	} {
		if _, err := Parse(path, []byte(content)); err == nil || err.Error() != want {
			t.Errorf("Parse(%q): %v, want %q", content, err, want)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); err == nil || err.Error() != want+hint {
			t.Errorf("Load(%q): %v, want %q", content, err, want+hint)
		}
		if _, _, err := Read(dir); err == nil || err.Error() != want+hint {
			t.Errorf("Read(%q): %v, want %q", content, err, want+hint)
		}
	}
	st, err := Parse(path, []byte(`{"version": 1, "networks": {"lab": {"port": 51820, "members": {}}}}`))
	if err != nil || st.Networks["lab"].Port != 51820 {
		t.Errorf("Parse = %+v, %v", st, err)
	}
}

// TestEncode: Encode is what Write writes, and refuses what Load would.
func TestEncode(t *testing.T) {
	dir := t.TempDir()
	st := New()
	st.Net("lab").Port = 51820
	enc, err := st.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileName)); err == nil {
		t.Fatal("Encode wrote a file")
	}
	wrote, err := st.Write(dir)
	if err != nil || !bytes.Equal(enc, wrote) || !bytes.HasSuffix(enc, []byte("}\n")) {
		t.Errorf("Encode gave\n%s\nWrite wrote\n%s (%v)", enc, wrote, err)
	}
	st.Networks["lab"].Members["pve1"] = nil
	if _, err := st.Encode(); err == nil || !strings.Contains(err.Error(), "not saving wglink.state.json: network lab, member pve1: null") {
		t.Errorf("Encode of a state Load would refuse: %v", err)
	}
}

// TestBackup (CF-08): a copy of the state file under a name with the time
// in it, in UTC. Backup never writes over a file.
func TestBackup(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 5, 9, 30, 12, 999, time.FixedZone("", -5*3600)) // 14:30:12 UTC
	want := []string{"wglink.state.json.20261205T143012Z.bak", "wglink.state.json.20261205T143012Z.2.bak", "wglink.state.json.20261205T143012Z.3.bak"}
	for i, name := range want {
		content := []byte(fmt.Sprintf("content %d\x00\n", i))
		got, err := Backup(dir, content, 0o644, at)
		if err != nil || got != name {
			t.Fatalf("Backup %d = %q, %v; want %q", i+1, got, err, name)
		}
		for j := 0; j <= i; j++ {
			held, err := os.ReadFile(filepath.Join(dir, want[j]))
			if wantHeld := fmt.Sprintf("content %d\x00\n", j); err != nil || string(held) != wantHeld {
				t.Errorf("after backup %d, %s holds %q (%v), want %q", i+1, want[j], held, err, wantHeld)
			}
		}
	}
	if fi, err := os.Stat(filepath.Join(dir, want[0])); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("the copy's mode: %v, %v", fi.Mode(), err)
	}
	// The copy of a file only its owner can read is the same.
	if got, err := Backup(dir, []byte("private"), 0o600, at.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	} else if fi, err := os.Stat(filepath.Join(dir, got)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the copy of a 0600 file: %v, %v", fi.Mode(), err)
	}
	// A name that is taken by anything, a dangling link included, is left.
	later := at.Add(time.Second)
	taken := filepath.Join(dir, "wglink.state.json.20261205T143013Z.bak")
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), taken); err != nil {
		t.Fatal(err)
	}
	if got, err := Backup(dir, []byte("x"), 0o644, later); err != nil || got != "wglink.state.json.20261205T143013Z.2.bak" {
		t.Errorf("Backup beside a link = %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "elsewhere")); err == nil {
		t.Error("Backup wrote through a link")
	}
	// An empty file is a file: its copy is empty.
	if got, err := Backup(dir, nil, 0o644, at.Add(time.Hour)); err != nil || got != "wglink.state.json.20261205T153012Z.bak" {
		t.Errorf("Backup of an empty file = %q, %v", got, err)
	}

	if got, err := Backup(filepath.Join(dir, "missing"), []byte("x"), 0o644, at); err == nil || got != "" {
		t.Errorf("Backup into a directory that isn't there = %q, %v", got, err)
	}
	full := t.TempDir()
	for n := 1; n <= 1000; n++ {
		name := "wglink.state.json.20261205T143012Z.bak"
		if n > 1 {
			name = fmt.Sprintf("wglink.state.json.20261205T143012Z.%d.bak", n)
		}
		if err := os.WriteFile(filepath.Join(full, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := Backup(full, []byte("x"), 0o644, at); err == nil || got != "" || !strings.Contains(err.Error(), "too many backups named wglink.state.json.20261205T143012Z*.bak") {
		t.Errorf("Backup with every name taken = %q, %v", got, err)
	}
	if names, _ := os.ReadDir(full); len(names) != 1000 {
		t.Errorf("Backup with every name taken left %d files", len(names))
	}
}
