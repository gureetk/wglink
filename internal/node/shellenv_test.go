package node

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/wgconf"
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
			// A hub started again without wglink, and wglink turning its
			// forwarding on (F-01).
			hub := renderedHub(false)
			have, err := n.Write(ctx, Write{Iface: "wg-lab", Config: hub})
			if err != nil {
				t.Fatalf("write a hub: %v", err)
			}
			f.WgQuick("down", "wg-lab")
			f.WgQuick("up", "wg-lab")
			if facts, err := n.Probe(ctx, []string{"wg-lab"}); err != nil || facts.Ifaces["wg-lab"].Forwarding["ipv4"] != ForwardOff {
				t.Errorf("probe of the hub: %v", err)
			}
			if err := n.Forward(ctx, "wg-lab", hub, have); err != nil {
				t.Fatalf("forward: %v", err)
			}
			if got := f.Forwarding("wg-lab", "ipv4"); got != "1" {
				t.Errorf("hub's forwarding after forward = %q", got)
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

// TestScriptsWithSHELLOPTS: where a node's sh is bash and its environment
// exports SHELLOPTS, bash turns on each option it names before the script's
// first line, and the script's header turns off the ones that would change
// what it does (F-07 of the final check): noglob (no file is found by a
// pattern), noclobber (">" can't replace a file, such as a hub's
// forwarding setting), xtrace and verbose (the script, with the keys it
// handles, goes to stderr and so to the controller) and allexport (every
// variable the script sets, its preshared keys among them, goes into the
// environment of each program it runs). One option at a time, a node goes
// through a key, a preshared key, a hub's config, the probe and a removal.
func TestScriptsWithSHELLOPTS(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	// bash started as "sh", as on a node whose /bin/sh is bash.
	sh := filepath.Join(t.TempDir(), "sh")
	if err := os.Symlink(bash, sh); err != nil {
		t.Fatal(err)
	}
	// The header's lines, the ones before the variables and lib.sh, which
	// bash echoes (verbose) or traces (xtrace) until the header turns the
	// options off.
	script, err := build("probe", nil)
	if err != nil {
		t.Fatal(err)
	}
	lib, err := scripts.ReadFile("scripts/lib.sh")
	if err != nil {
		t.Fatal(err)
	}
	head, _, _ := strings.Cut(string(script), string(lib))
	var header []string
	for _, line := range strings.Split(head, "\n") {
		header = append(header, line, "+ "+line)
	}
	hub, err := wgconf.Parse(rendered(true))
	if err != nil {
		t.Fatal(err)
	}
	hub.Forward = true
	for _, opt := range []string{"noglob", "noclobber", "xtrace", "verbose", "allexport"} {
		t.Run(opt, func(t *testing.T) {
			// SHELLOPTS is set for bash alone: the fake's exec wrapper may
			// itself be bash, for which SHELLOPTS can't be exported.
			shell := []string{"env", "SHELLOPTS=" + opt, sh}
			nodetest.NeedStubbedIP(t, shell)
			f := nodetest.New(t, shell, 0)
			// chmod notes the environment it is given.
			f.SetTool("chmod", "#!/bin/sh\nenv >>\"$STUB/chmod.env\"\nPATH=$STUB_SYSPATH exec chmod \"$@\"\n")
			n := Node{Runner: runner.Exec{Prefix: f.Exec()}, Dir: f.Dir, Service: "none"}

			if _, _, err := n.EnsureKey(ctx, "wg-lab"); err != nil {
				t.Fatalf("key: %v", err)
			}
			psk := secret("psk nas")
			if err := n.SetPSKs(ctx, "wg-lab", map[string]string{"nas": psk}); err != nil {
				t.Fatalf("psk: %v", err)
			}
			if env, err := os.ReadFile(filepath.Join(f.Stub, "chmod.env")); err != nil || strings.Contains(string(env), psk) || strings.Contains(string(env), "WG_IFACE=") {
				t.Errorf("the environment of a program psk.sh ran (%v):\n%s", err, env)
			}
			if _, err := n.Write(ctx, Write{Iface: "wg-lab", Config: wgconf.Render(hub), Mode: wgconf.Restart}); err != nil {
				t.Fatalf("write: %v", err)
			}
			if got := f.Forwarding("wg-lab", "ipv4"); got != "1" {
				t.Errorf("hub's forwarding = %q", got)
			}
			facts, err := n.Probe(ctx, []string{"wg-lab"})
			if err != nil {
				t.Fatalf("probe: %v", err)
			}
			if lab := facts.Ifaces["wg-lab"]; facts.Managed["wg-lab"] != "lab" || lab == nil || lab.Conf != ConfManaged || lab.PSKFile["nas"] == "" {
				t.Errorf("probe: managed %v, wg-lab = %+v", facts.Managed, lab)
			}
			// Started again without wglink, the hub forwards nothing until
			// wglink turns it on (F-01).
			f.WgQuick("down", "wg-lab")
			f.WgQuick("up", "wg-lab")
			if err := n.Forward(ctx, "wg-lab", wgconf.Render(hub), facts.Ifaces["wg-lab"].Config); err != nil {
				t.Fatalf("forward: %v", err)
			}
			if got := f.Forwarding("wg-lab", "ipv4"); got != "1" {
				t.Errorf("hub's forwarding after forward = %q", got)
			}
			if _, err := n.Remove(ctx, "wg-lab"); err != nil {
				t.Fatalf("remove: %v", err)
			}
			if entries, _ := os.ReadDir(f.Dir); len(entries) != 0 {
				t.Errorf("left after the removal: %v", entries)
			}
			// Nothing of a script on stderr but the header's lines before
			// the options are off. The fake checks for keys by itself.
			runs, _ := filepath.Glob(filepath.Join(f.Stub, "runs", "*.err"))
			for _, run := range runs {
				b, _ := os.ReadFile(run)
				var rest []string
				for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
					if line != "" && !slices.Contains(header, line) {
						rest = append(rest, line)
					}
				}
				if len(rest) > 0 {
					t.Errorf("%s printed on stderr:\n%s", filepath.Base(run), strings.Join(rest[:min(len(rest), 12)], "\n"))
				}
			}
		})
	}
}
