package node

import (
	"fmt"
	"net/netip"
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
	for _, opt := range []string{"noglob", "noclobber", "xtrace", "verbose", "allexport", "pipefail"} {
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

// shellsWith returns nodetest.Shells and bash as a node runs it whose
// /bin/sh is bash, started as "sh", each with env and the variables set
// in front, for the script's shell alone: the fake's exec wrapper may
// itself be bash, for which SHELLOPTS can't be exported. Each shell is
// named by its full path, which env finds also where the fake's PATH has
// only busybox's applets.
func shellsWith(t *testing.T, set ...string) map[string][]string {
	t.Helper()
	shells := nodetest.Shells(t)
	if bash, err := exec.LookPath("bash"); err == nil {
		sh := filepath.Join(t.TempDir(), "sh")
		if err := os.Symlink(bash, sh); err != nil {
			t.Fatal(err)
		}
		shells["bash as sh"] = []string{sh}
	}
	out := map[string][]string{}
	for name, shell := range shells {
		path, err := exec.LookPath(shell[0])
		if err != nil {
			t.Fatal(err)
		}
		out[name] = slices.Concat([]string{"env"}, set, []string{path}, shell[1:])
	}
	return out
}

// wgQuickInBash stands in for wg-quick on a fake node as the real one is:
// a bash script that reads its config line by line into variables, as its
// parse_options does for each command it runs, the private key with the
// rest. bash turns on the options SHELLOPTS names and runs the file
// BASH_ENV names before a script's first line, and with xtrace on it
// prints each of those assignments on stderr. The fake notes in
// $STUB/wg-quick.env which of the two variables it was started with, then
// hands on to the fake's own wg-quick.
const wgQuickInBash = `#!/bin/bash
tr '\000' '\n' </proc/$$/environ | grep -E '^(SHELLOPTS|BASH_ENV)=' >>"$STUB/wg-quick.env"
conf=$STUB_WGDIR/$2.conf
if [[ -f $conf ]]; then
	while IFS= read -r line || [[ -n $line ]]; do
		stripped=${line%%\#*}
		key=${stripped%%=*}
		value=${stripped#*=}
		key=${key//[[:space:]]/}
		value=${value//[[:space:]]/}
		if [[ ${key,,} == privatekey ]]; then private_key=$value; fi
	done <"$conf"
fi
exec wg-quick.wrapped "$@"
`

// throughWgQuick takes a node without systemd, whose wg-quick is
// wgQuickInBash, through every way a script runs wg-quick: a start (up),
// a live write (strip), a restart (down, up), a live write that fails at wg
// syncconf and a restart that fails at wg-quick up, both because wg
// refuses the private key, a start, and a removal (down). It returns the
// errors of the two writes that fail.
func throughWgQuick(t *testing.T, shell []string) (*nodetest.Fake, []error) {
	t.Helper()
	nodetest.NeedStubbedIP(t, shell)
	f := nodetest.New(t, shell, 0)
	f.WrapTool("wg-quick", wgQuickInBash)
	// Through the exec wrapper, which keeps what each script printed: the
	// fake fails the test for a key in any of it, on either stream.
	n := Node{Runner: runner.Exec{Prefix: f.Exec()}, Dir: f.Dir, Service: "none"}
	if _, _, err := n.EnsureKey(ctx, "wg-lab"); err != nil {
		t.Fatalf("key: %v", err)
	}
	write := func(mode wgconf.Change) error {
		_, err := n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false), Mode: mode})
		return err
	}
	for _, w := range []struct {
		what string
		mode wgconf.Change
	}{{"start", wgconf.Restart}, {"live write", wgconf.Live}, {"restart", wgconf.Restart}} {
		if err := write(w.mode); err != nil {
			t.Fatalf("%s: %v", w.what, err)
		}
	}
	// wg refuses the private key, and quotes it, which hide_keys hides.
	f.WriteStub("wg-refuses", "key")
	var errs []error
	for _, w := range []struct {
		what string
		mode wgconf.Change
	}{{"live write", wgconf.Live}, {"restart", wgconf.Restart}} {
		err := write(w.mode)
		if err == nil || !strings.Contains(err.Error(), "Key is not the correct length or format (wglink hid the value)") {
			t.Fatalf("%s where wg refuses the key: %v", w.what, err)
		}
		errs = append(errs, err)
	}
	if err := os.Remove(filepath.Join(f.Stub, "wg-refuses")); err != nil {
		t.Fatal(err)
	}
	if err := write(wgconf.Restart); err != nil {
		t.Fatalf("start: %v", err)
	}
	if _, err := n.Remove(ctx, "wg-lab"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	// up, strip, down, up, strip, down, up (which fails), up, down.
	var ran []string
	for _, line := range strings.Split(f.Log(), "\n") {
		if verb, ok := strings.CutPrefix(line, "wg-quick "); ok {
			ran = append(ran, strings.Fields(verb)[0])
		}
	}
	if got, want := strings.Join(ran, " "), "up strip down up strip down up up down"; got != want {
		t.Errorf("wg-quick ran %q, want %q", got, want)
	}
	return f, errs
}

// TestWgQuickWithoutTheNodesShellOptions: wg-quick is a bash script, and
// bash takes options from SHELLOPTS, and runs the file BASH_ENV names, out
// of the environment it is started in, whoever starts it. The header of a
// script can turn SHELLOPTS's options off for wg-quick only where sh is
// bash (bash keeps an exported SHELLOPTS in step with its options), and
// BASH_ENV not at all. So on a node whose environment has SHELLOPTS=xtrace,
// with dash or busybox as sh, or a BASH_ENV file that runs "set -x", with
// any sh, wg-quick printed each line of the config it read, the private
// key with it, on stderr, from where it reached the controller in the
// error of a write that failed. Each script runs wg-quick without both.
func TestWgQuickWithoutTheNodesShellOptions(t *testing.T) {
	trace := filepath.Join(t.TempDir(), "trace.sh")
	if err := os.WriteFile(trace, []byte("set -x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash for wg-quick")
	}
	for _, set := range []string{"SHELLOPTS=xtrace", "BASH_ENV=" + trace} {
		variable, _, _ := strings.Cut(set, "=")
		for name, shell := range shellsWith(t, set) {
			t.Run(name+"/"+variable, func(t *testing.T) {
				// The fake checks every script's stdout and stderr for a
				// key by itself (CheckLeaks), once the test is over.
				_, errs := throughWgQuick(t, shell)
				for _, err := range errs {
					if msg := err.Error(); strings.Contains(msg, "priv0") || strings.Contains(msg, "PrivateKey") {
						t.Errorf("the error of a write that failed shows the private key:\n%s", msg)
					}
				}
			})
		}
	}
}

// TestWgQuickGetsNeitherVariable: the scripts start wg-quick without
// SHELLOPTS and BASH_ENV, also where the header has turned xtrace off and
// bash as sh passes on a SHELLOPTS that no longer has it: wg-quick takes
// nothing from either.
func TestWgQuickGetsNeitherVariable(t *testing.T) {
	trace := filepath.Join(t.TempDir(), "trace.sh")
	if err := os.WriteFile(trace, []byte("set -x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash for wg-quick")
	}
	for name, shell := range shellsWith(t, "SHELLOPTS=xtrace", "BASH_ENV="+trace) {
		t.Run(name, func(t *testing.T) {
			f, _ := throughWgQuick(t, shell)
			got, err := os.ReadFile(filepath.Join(f.Stub, "wg-quick.env"))
			if err != nil {
				t.Fatalf("wg-quick noted nothing: %v", err)
			}
			if len(got) > 0 {
				t.Errorf("wg-quick was started with:\n%s", got)
			}
		})
	}
}

// bigConfig renders a config of more than 120,000 bytes, far more than a
// pipe holds (64 KiB on Linux), for 1,000 peers of which the first psks
// have a preshared key.
func bigConfig(t *testing.T, psks int) []byte {
	t.Helper()
	i := wgconf.Interface{Network: "lab", Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.1/16")}, ListenPort: 51820}
	for n := range 1000 {
		i.Peers = append(i.Peers, wgconf.Peer{
			Name: fmt.Sprintf("p%04d", n), PublicKey: fmt.Sprintf("pub%039dA=", n+2), PresharedKey: n < psks,
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 99, byte((n + 2) / 256), byte((n + 2) % 256)}), 32)},
			Endpoint:   fmt.Sprintf("p%04d.example.lan:51820", n),
		})
	}
	config := wgconf.Render(i)
	if len(config) < 120000 {
		t.Fatalf("the config has %d bytes", len(config))
	}
	return config
}

// TestPresharedKeysWithPipefail: where sh is bash and the node's
// environment exports SHELLOPTS=pipefail, a pipeline fails when any of
// its commands does. A write without a timer deletes the preshared key
// files its config doesn't use, and asked of each file whether the config
// uses it with "! printf CONFIG | grep -q LINE": grep stops at the first
// line that matches, and printf, which still has more of a config bigger
// than a pipe holds to write, is ended by SIGPIPE. With pipefail that
// made the pipeline fail, the peer count as unused, and its key file go
// while the config still used it. The header turns pipefail off.
func TestPresharedKeysWithPipefail(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	const psks = 20
	config := bigConfig(t, psks)
	for name, shell := range map[string][]string{
		"bash":       {"env", "SHELLOPTS=pipefail", bash, "--posix"},
		"bash as sh": shellsWith(t, "SHELLOPTS=pipefail")["bash as sh"],
	} {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubbedIP(t, shell)
			f := nodetest.New(t, shell, 0)
			n := Node{Runner: f.Runner(), Dir: f.Dir, Service: "none"}
			if _, _, err := n.EnsureKey(ctx, "wg-lab"); err != nil {
				t.Fatalf("key: %v", err)
			}
			// The first peers' keys, whose lines grep finds early in the
			// config, and one of a peer the config no longer has.
			for p := range psks {
				f.WriteFile(fmt.Sprintf("wg-lab.psk.p%04d", p), secret(fmt.Sprint("psk ", p))+"\n")
			}
			f.WriteFile("wg-lab.psk.gone", secret("psk gone")+"\n")
			// A start, then a restart.
			for _, what := range []string{"start", "restart"} {
				if _, err := n.Write(ctx, Write{Iface: "wg-lab", Config: config, Mode: wgconf.Restart}); err != nil {
					t.Fatalf("%s: %v", what, err)
				}
				var gone []string
				for p := range psks {
					if _, err := os.Stat(filepath.Join(f.Dir, fmt.Sprintf("wg-lab.psk.p%04d", p))); err != nil {
						gone = append(gone, fmt.Sprintf("p%04d", p))
					}
				}
				if len(gone) > 0 {
					t.Fatalf("the %s deleted the preshared key files of %d peers its config uses: %v", what, len(gone), gone)
				}
				if _, err := os.Stat(filepath.Join(f.Dir, "wg-lab.psk.gone")); err == nil {
					t.Errorf("the %s kept the preshared key file that its config doesn't use", what)
				}
			}
		})
	}
}
