package config

import (
	"strings"
	"testing"
)

// CF-28: AddNode never replaces a node; SetNode does, as before.
func TestAddNodeRefusesATakenName(t *testing.T) {
	d, err := ParseDoc([]byte("version: 1\nnodes:\n  web-101: {ssh: root@web-101.lan}\nnetworks: {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	err = d.AddNode("web-101", Field{"pct", Flow{V: map[string]any{"via": "pve1", "vmid": 101}}})
	if err == nil || err.Error() != "node web-101 already exists" {
		t.Fatalf("AddNode over web-101 = %v", err)
	}
	if err := d.AddNode("web-102", Field{"ssh", "root@web-102.lan"}); err != nil {
		t.Fatal(err)
	}
	b, _ := d.Bytes()
	if !strings.Contains(string(b), "web-101: {ssh: root@web-101.lan}") || !strings.Contains(string(b), "web-102:") {
		t.Errorf("wglink.yaml:\n%s", b)
	}
	if err := d.SetNode("web-101", Field{"ssh", "root@elsewhere"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := d.Bytes(); !strings.Contains(string(b), "root@elsewhere") {
		t.Errorf("SetNode didn't replace web-101:\n%s", b)
	}
}
