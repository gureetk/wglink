package engine

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/node"
	"github.com/gureetk/wglink/internal/state"
	"github.com/gureetk/wglink/internal/wgconf"
)

// CF-03: nodes send only the configs wglink wrote, and only the lines it
// writes in them. Edits made on a node still show, and the hashes in state
// files from before still match.

// oldPublic is wgconf.Public as it was before CF-03.
func oldPublic(text []byte) []byte {
	priv := regexp.MustCompile(`(?im)^[ \t]*PrivateKey[ \t]*=.*\n?`)
	psk := regexp.MustCompile(`(?im)^([ \t]*PresharedKey[ \t]*=).*$`)
	return psk.ReplaceAll(priv.ReplaceAll(text, nil), []byte("$1 (set)"))
}

// TestExportHashUnchanged: state records an export's hash, so a manual
// node's export, a hub's with preshared keys too, hashes as before, and
// nobody has to export again.
func TestExportHashUnchanged(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	yaml := strings.Replace(withPhone(phoneKey, "pve1, nas, phone"), "members: [pve1, nas, phone]", "members: [pve1, nas, phone], hub: phone, psk: true, ipv6: auto", 1)
	l.apply(yaml, Options{})
	ex, err := l.session(yaml).Export(ctx, "lab", "phone")
	if err != nil {
		t.Fatal(err)
	}
	text := ex.Config
	for _, want := range []string{"# Exported by wglink for phone", "PresharedKey = @nas", "PostUp = " + wgconf.ForwardHook} {
		if !strings.Contains(string(text), want) {
			t.Fatalf("the export lacks %q:\n%s", want, text)
		}
	}
	if got := wgconf.Public(text); string(got) != string(oldPublic(text)) || strings.Contains(string(got), wgconf.HiddenLine) {
		t.Errorf("the export's public form changed:\n%s\nwas:\n%s", got, oldPublic(text))
	}
	if _, p := l.plan(yaml, Options{}); members(p, "lab")["phone"].Action != Keep {
		t.Errorf("plan:\n%s", render(p))
	}
}

// TestEditsShowWithoutTheirText: a hook and a commented-out key added to
// a config wglink wrote show as edits in plan and status, and apply puts
// the file back, but neither line reaches the controller.
func TestEditsShowWithoutTheirText(t *testing.T) {
	const tok = "c2VjcmV0IHRva2VuIGZvciB0aGUgaG9vaw"
	l := newLab(t, "pve1", "nas", "pi")
	yaml := strings.Replace(hubNet, "hub: pve1", "hub: pve1, psk: true", 1)
	l.apply(yaml, Options{})
	path := filepath.Join(l.fakes["pve1"].Dir, "wg-lab.conf")
	conf, _ := os.ReadFile(path)
	edited := strings.Replace(string(conf), "[Interface]\n", "[Interface]\n# old key: "+tok+"\n", 1) + "PostUp = curl -H 'Bearer " + tok + "' https://example.invalid\n"
	os.WriteFile(path, []byte(edited), 0o600)

	_, p := l.plan(yaml, Options{})
	m := members(p, "lab")["pve1"]
	if !m.Drift || m.Action != Live || !strings.Contains(strings.Join(m.Reasons, ","), "edited on the node") {
		t.Errorf("pve1 = %+v", m)
	}
	// Three hidden lines: the comment, the hook, and the private key, no
	// longer right after [Interface].
	got := string(p.facts["pve1"].Ifaces["wg-lab"].Config)
	if strings.Contains(got, tok) || strings.Count(got, wgconf.HiddenLine) != 3 {
		t.Errorf("pve1 sent:\n%s", got)
	}
	r := l.status(yaml, StatusOptions{NoPing: true})
	for _, rm := range r.Networks[0].Members {
		if rm.Drift != (rm.Node == "pve1") {
			t.Errorf("status: %s drift %v", rm.Node, rm.Drift)
		}
	}
	l.apply(yaml, Options{})
	if c := l.conf("pve1", "wg-lab"); strings.Contains(c, tok) {
		t.Errorf("apply left the edits:\n%s", c)
	}
	if _, p := l.plan(yaml, Options{}); !p.Empty() {
		t.Errorf("not converged:\n%s", render(p))
	}
}

// TestUnmanagedConfigStaysOnTheNode: a config wglink didn't write is a plan
// problem without --adopt, as before, though the node no longer sends it.
func TestUnmanagedConfigStaysOnTheNode(t *testing.T) {
	const tok = "dG9rZW4gaW4gYW4gdW5tYW5hZ2VkIGNvbmZpZw"
	l := newLab(t, "pve1", "nas")
	os.WriteFile(filepath.Join(l.fakes["pve1"].Dir, "wg-lab.conf"), []byte("[Interface]\nAddress = 10.99.0.1/24\nListenPort = 51820\nPostUp = notify "+tok+"\n"), 0o600)
	_, p := l.plan(labNet, Options{})
	if len(p.Problems) != 1 || !strings.Contains(p.Problems[0], "--adopt") {
		t.Errorf("problems = %v", p.Problems)
	}
	i := p.facts["pve1"].Ifaces["wg-lab"]
	if i.Conf != node.ConfUnmanaged || i.Config != nil {
		t.Errorf("pve1's wg-lab = %+v", i)
	}
	l.apply(labNet, Options{Adopt: true})
	if c := l.conf("pve1", "wg-lab"); !wgconf.IsManaged([]byte(c)) || strings.Contains(c, tok) {
		t.Errorf("after --adopt:\n%s", c)
	}
	if _, p := l.plan(labNet, Options{}); !p.Empty() {
		t.Errorf("not converged:\n%s", render(p))
	}
}

// TestRebuildHubWithPSKs: state rebuild reads hub configs with their hub
// line and masked preshared keys, and records the hashes apply recorded.
func TestRebuildHubWithPSKs(t *testing.T) {
	l := newLab(t, "pve1", "nas", "pi")
	yaml := strings.Replace(hubNet, "hub: pve1", "hub: pve1, psk: true, ipv6: auto", 1)
	l.apply(yaml, Options{})
	path := filepath.Join(l.dir, state.FileName)
	want, _ := os.ReadFile(path)
	os.Remove(path)
	if _, err := l.session(yaml).Rebuild(ctx, nil); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	if !sameJSON(t, got, want) {
		t.Errorf("rebuilt state:\n%s\nwant:\n%s", got, want)
	}
	if _, p := l.plan(yaml, Options{}); !p.Empty() {
		t.Errorf("plan after rebuild:\n%s", render(p))
	}
}

// TestLocalStatusOfAnUnmanagedConfig: status --local shows an interface
// whose config wglink didn't write from what wg reports, without reading
// the config.
func TestLocalStatusOfAnUnmanagedConfig(t *testing.T) {
	l := newLab(t, "pve1", "nas")
	l.apply(labNet, Options{})
	f := l.fakes["pve1"]
	f.SetUp("wg0", false)
	f.WriteStub("dump.wg0", "priv00000000000000000000000000000000000009A=\tpub000000000000000000000000000000000000009A=\t51000\toff\n"+
		"peerkeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t(none)\t203.0.113.5:51820\t10.8.0.0/24,10.8.0.1/32\t0\t10\t20\t25\n")
	f.WriteFile("wg0.conf", "[Interface]\nAddress = 10.8.0.2/24\n\n[Peer]\n# laptop\nPublicKey = peerkeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")
	nd, _ := l.session(labNet).Node("pve1")
	ifaces, err := LocalStatus(ctx, nd, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(ifaces) != 2 || ifaces[1].Name != "wg0" {
		t.Fatalf("interfaces = %+v", ifaces)
	}
	if wg0 := ifaces[1]; !wg0.Up || wg0.Port != 51000 || len(wg0.Addresses) != 0 || len(wg0.Peers) != 1 || wg0.Peers[0].Name != "" {
		t.Errorf("wg0 = %+v", wg0)
	}
	if lab := ifaces[0]; lab.Network != "lab" || len(lab.Addresses) != 1 || lab.Peers[0].Name != "nas" {
		t.Errorf("wg-lab = %+v", lab)
	}
}
