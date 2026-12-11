package node

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/runner"
)

// The node's environment reaches every script: sshd passes on what
// /etc/environment or its SetEnv gives, and a local or exec: node gets the
// environment wglink itself runs in. The scripts must work whatever is in
// it. TestScriptsRunInTheCLocale covers the locale.

// TestScriptsWithPOSIXLYCORRECT: with POSIXLY_CORRECT set, GNU and busybox
// tools stop reading options at the first operand, so a "--" after one is a
// file name: "chmod 600 -- FILE" fails, and with it every new key and every
// preshared key (F-02 of the final check). Each script must still work, and
// say nothing on stderr.
func TestScriptsWithPOSIXLYCORRECT(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubbedIP(t, shell)
			f := nodetest.New(t, shell, 0)
			f.SetEnv("POSIXLY_CORRECT", "1")
			// Through the exec wrapper, which keeps what each script printed.
			n := Node{Runner: runner.Exec{Prefix: f.Exec()}, Dir: f.Dir, Service: "none"}

			// A key file that is there already, too wide, as after a copy.
			key := filepath.Join(f.Dir, "wg-lab.key")
			if err := os.WriteFile(key, []byte("priv00000000000000000000000000000000000001A=\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, _, err := n.EnsureKey(ctx, "wg-lab"); err != nil {
				t.Fatalf("key: %v", err)
			}
			if fi, err := os.Stat(key); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("key file: %v %v", fi.Mode(), err)
			}
			if _, err := n.RotateKey(ctx, "wg-lab"); err != nil {
				t.Fatalf("rotate: %v", err)
			}
			if err := n.SetPSKs(ctx, "wg-lab", map[string]string{"nas": secret("psk nas")}); err != nil {
				t.Fatalf("psk: %v", err)
			}
			if fi, err := os.Stat(filepath.Join(f.Dir, "wg-lab.psk.nas")); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("preshared key file: %v %v", fi.Mode(), err)
			}
			if _, err := n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true)}); err != nil {
				t.Fatalf("write: %v", err)
			}
			facts, err := n.Probe(ctx, []string{"wg-lab"})
			if err != nil {
				t.Fatalf("probe: %v", err)
			}
			if got := facts.Managed["wg-lab"]; got != "lab" {
				t.Errorf("probe: wg-lab is managed for network %q", got)
			}
			if lab := facts.Ifaces["wg-lab"]; lab == nil || lab.Conf != ConfManaged || lab.PSKFile["nas"] == "" {
				t.Errorf("probe: wg-lab = %+v", lab)
			}
			noStderr(t, f)
		})
	}
}

// noStderr fails the test for each script run through f's exec wrapper that
// printed something on stderr.
func noStderr(t *testing.T, f *nodetest.Fake) {
	t.Helper()
	runs, _ := filepath.Glob(filepath.Join(f.Stub, "runs", "*.err"))
	if len(runs) == 0 {
		t.Fatal("no script ran through the exec wrapper")
	}
	for _, run := range runs {
		if b, _ := os.ReadFile(run); len(b) > 0 {
			t.Errorf("%s printed on stderr:\n%s", filepath.Base(run), b)
		}
	}
}
