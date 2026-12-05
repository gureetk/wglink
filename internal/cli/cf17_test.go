package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/state"
	"github.com/gureetk/wglink/internal/wgconf"
)

// CF-17: export delivers the config before it stores a preshared key on a
// peer, records the export, or saves a new public key; a config that can't
// be delivered changes nothing. A peer that can't store its key once the
// config is out is recorded as such, and a new key pair marks the device's
// other networks as needing an export.

// runCLITo runs wglink with stdout going to out, and returns what it
// printed on stderr.
func runCLITo(out io.Writer, args ...string) (string, error) {
	var errOut bytes.Buffer
	root := newRoot("v1.2.3")
	root.SetOut(out)
	root.SetErr(&errOut)
	root.SetIn(strings.NewReader(""))
	root.SetArgs(append([]string{}, args...))
	err := root.Execute()
	return errOut.String(), err
}

// brokenPipe is stdout with nobody reading it, as with "| qrencode" when
// qrencode isn't installed.
type brokenPipe struct{}

func (brokenPipe) Write([]byte) (int, error) {
	return 0, errors.New("write |1: broken pipe (injected)")
}

// cf17Lab is pve1 and nas in lab, with preshared keys, applied, and phone,
// a manual node without a key yet, in lab.
func cf17Lab(t *testing.T) (string, map[string]*nodetest.Fake) {
	t.Helper()
	dir, fakes := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab", "--psk")
	wg(t, dir, "apply", "--yes")
	wg(t, dir, "node", "add", "phone", "--manual")
	wg(t, dir, "net", "join", "lab", "phone")
	return dir, fakes
}

// filesOf is what an export may change: wglink.yaml, the state file, and
// the peers' preshared key files for phone.
func filesOf(t *testing.T, dir string, fakes map[string]*nodetest.Fake) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, f := range []string{"wglink.yaml", state.FileName} {
		b, _ := os.ReadFile(filepath.Join(dir, f))
		out[f] = string(b)
	}
	for name, f := range fakes {
		b, _ := os.ReadFile(filepath.Join(f.Dir, "wg-lab.psk.phone"))
		out[name+" wg-lab.psk.phone"] = string(b)
	}
	return out
}

// sameFiles names the files that changed, without their contents: the
// preshared key files hold keys.
func sameFiles(t *testing.T, before, after map[string]string) {
	t.Helper()
	for k, v := range before {
		if after[k] != v {
			t.Errorf("%s changed", k)
		}
	}
}

func TestExportThatCantBeDelivered(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(t *testing.T, dir string) error
		want string
	}{
		{"-o names a directory", func(t *testing.T, dir string) error {
			out := t.TempDir()
			_, err := runCLITo(io.Discard, "--dir", dir, "export", "lab", "phone", "-o", out)
			if left, _ := os.ReadDir(out); len(left) > 0 {
				t.Errorf("left %v in the directory", left)
			}
			return err
		}, "is a directory"},
		{"stdout fails", func(t *testing.T, dir string) error {
			_, err := runCLITo(brokenPipe{}, "--dir", dir, "export", "lab", "phone")
			return err
		}, "broken pipe"},
	} {
		for _, again := range []bool{false, true} {
			name := tc.name + ", first export"
			if again {
				name = tc.name + ", --new-key"
			}
			t.Run(name, func(t *testing.T) {
				dir, fakes := cf17Lab(t)
				if again {
					wg(t, dir, "export", "lab", "phone", "-o", filepath.Join(t.TempDir(), "phone.conf"))
					wg(t, dir, "apply", "--yes")
				}
				before := filesOf(t, dir, fakes)
				err := tc.run(t, dir)
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("err = %v, want %q", err, tc.want)
				}
				sameFiles(t, before, filesOf(t, dir, fakes))
				if plan := wg(t, dir, "plan"); again && !strings.Contains(plan, "Everything is up to date.") {
					t.Errorf("plan:\n%s", plan)
				}
			})
		}
	}
}

// TestExportStoresWhatItCan: pve1 can't store its key for phone once the
// config is out. nas stores its own, the export is recorded with the keys
// the config has, and the new key pair is saved; plan asks for the export
// again, naming pve1, and apply keeps nas and phone paired.
func TestExportStoresWhatItCan(t *testing.T) {
	dir, fakes := cf17Lab(t)
	pve1 := fakes["pve1"]
	pve1.SetTool("chmod", "#!/bin/sh\nif [ -e \"$STUB/chmod-fails\" ]; then echo 'chmod: injected failure' >&2; exit 1; fi\nPATH=$STUB_SYSPATH exec chmod \"$@\"\n")
	pve1.WriteStub("chmod-fails", "")

	file := filepath.Join(t.TempDir(), "phone.conf")
	stderr, err := runCLITo(io.Discard, "--dir", dir, "export", "lab", "phone", "-o", file)
	if err == nil || !strings.Contains(err.Error(), "storing a preshared key for phone on pve1") || !strings.Contains(err.Error(), "the config was given out") {
		t.Fatalf("err = %v", err)
	}
	conf, _ := os.ReadFile(file)
	psk := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^# (\w+)\n(?:.*\n)*?PresharedKey = (\S+)$`).FindAllStringSubmatch(string(conf), -1) {
		psk[m[1]] = m[2]
	}
	priv := regexp.MustCompile(`(?m)^PrivateKey = (\S+)$`).FindStringSubmatch(string(conf))
	if len(psk) != 2 || priv == nil {
		t.Fatalf("config:\n%s", conf)
	}
	if !strings.Contains(stderr, "Made a new key pair for phone") {
		t.Errorf("stderr:\n%s", stderr)
	}
	pub, _ := wgconf.PublicKey(priv[1])
	if got := load(t, dir).Nodes["phone"].Manual.PubKey; got != pub {
		t.Errorf("wglink.yaml has %q for phone, the config's key is %q", got, pub)
	}
	if b, _ := os.ReadFile(filepath.Join(fakes["nas"].Dir, "wg-lab.psk.phone")); strings.TrimSpace(string(b)) != psk["nas"] {
		t.Error("nas didn't store its key")
	}
	st, err := state.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Networks["lab"].Members["phone"].PSKs; got["nas"] != wgconf.PSKHash(psk["nas"]) || got["pve1"] != wgconf.PSKHash(psk["pve1"]) {
		t.Errorf("recorded %v", got)
	}
	plan := wg(t, dir, "plan")
	if !regexp.MustCompile(`phone .*preshared key changed on pve1`).MatchString(plan) {
		t.Errorf("plan:\n%s", plan)
	}

	wg(t, dir, "apply", "--yes")
	nasConf, _ := os.ReadFile(filepath.Join(fakes["nas"].Dir, "wg-lab.conf"))
	if !strings.Contains(string(nasConf), "# phone\n") || !strings.Contains(string(nasConf), "PresharedKey = "+psk["nas"]+"\n") {
		t.Errorf("nas's config doesn't have the key phone was given:\n%s", nasConf)
	}

	// Once pve1 can store it, an export and an apply settle it.
	os.Remove(filepath.Join(pve1.Stub, "chmod-fails"))
	wg(t, dir, "export", "lab", "phone", "-o", file)
	wg(t, dir, "apply", "--yes")
	if plan := wg(t, dir, "plan"); !strings.Contains(plan, "Everything is up to date.") {
		t.Errorf("plan:\n%s", plan)
	}
}

// TestNewKeyForADeviceInTwoNetworks: a device has one key pair for all its
// networks. --new-key for one says so, and plan asks for the others'
// exports until they are done.
func TestNewKeyForADeviceInTwoNetworks(t *testing.T) {
	dir, _ := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	wg(t, dir, "connect", "pve1", "pi", "--name", "road")
	wg(t, dir, "node", "add", "phone", "--manual")
	wg(t, dir, "net", "join", "lab", "phone")
	wg(t, dir, "net", "join", "road", "phone")
	wg(t, dir, "apply", "--yes")
	tmp := t.TempDir()
	stderr, err := runCLITo(io.Discard, "--dir", dir, "export", "lab", "phone", "-o", filepath.Join(tmp, "lab.conf"))
	if err != nil || !strings.Contains(stderr, `phone is also in road: export phone there too with "wglink export road phone"`) {
		t.Errorf("first export: %v\n%s", err, stderr)
	}
	wg(t, dir, "export", "road", "phone", "-o", filepath.Join(tmp, "road.conf"))
	wg(t, dir, "apply", "--yes")
	if plan := wg(t, dir, "plan"); !strings.Contains(plan, "Everything is up to date.") {
		t.Fatalf("plan:\n%s", plan)
	}

	stderr, err = runCLITo(io.Discard, "--dir", dir, "export", "lab", "phone", "--new-key", "-o", filepath.Join(tmp, "lab.conf"))
	if err != nil || !strings.Contains(stderr, "phone is also in road. Its config there still has the old key pair") {
		t.Errorf("--new-key: %v\n%s", err, stderr)
	}
	for i := 0; i < 2; i++ {
		// Before and after the other members are applied.
		plan := wg(t, dir, "plan")
		lab, road, _ := strings.Cut(plan, "network road")
		if !regexp.MustCompile(`! phone .*its key pair changed since this config was exported`).MatchString(road) || strings.Contains(lab, "key pair changed") {
			t.Errorf("plan:\n%s", plan)
		}
		wg(t, dir, "apply", "--yes")
	}
	wg(t, dir, "export", "road", "phone", "-o", filepath.Join(tmp, "road.conf"))
	wg(t, dir, "apply", "--yes")
	if plan := wg(t, dir, "plan"); !strings.Contains(plan, "Everything is up to date.") {
		t.Errorf("plan after exporting road:\n%s", plan)
	}
}
