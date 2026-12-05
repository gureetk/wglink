package node

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/runner"
	"github.com/gureetk/wglink/internal/wgconf"
)

// damage gives the damaged key files of Stage 0.2 item 4, made from key.
// wg quotes each of them when it reads a config with it.
func damage(key string) map[string]string {
	return map[string]string{
		"bad base64":       key[:40] + "!!!=\n",
		"trailing garbage": key + "TRAILING-GARBAGE\n",
		"second line":      key + "\nSECOND-LINE-OF-THE-FILE " + key + "\n",
		"cut short":        key[:30] + "\n",
	}
}

// keyWrite is a write over a node that already has wg-lab up with a
// preshared key for nas, in each mode and with and without systemd.
type keyWrite struct {
	name, service string
	mode          wgconf.Change
}

var keyWrites = []keyWrite{
	{"live", "systemd", wgconf.Live},
	{"restart under systemd", "systemd", wgconf.Restart},
	{"live without systemd", "none", wgconf.Live},
	{"restart without systemd", "none", wgconf.Restart},
}

// upWithPSK sets up a node with wg-lab written and up, with a preshared key
// for nas, and returns its private key and the preshared key.
func upWithPSK(t *testing.T, shell []string, service string) (e *env, priv, psk string) {
	t.Helper()
	e = setup(t, shell, service)
	if _, _, err := e.n.EnsureKey(ctx, "wg-lab"); err != nil {
		t.Fatal(err)
	}
	psk = secret("nas psk")
	e.WriteFile("wg-lab.psk.nas", psk+"\n")
	if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true), Mode: wgconf.Restart}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(e.Dir, "wg-lab.key"))
	if err != nil {
		t.Fatal(err)
	}
	return e, strings.TrimSpace(string(b)), psk
}

// TestDamagedKeyFiles (CF-24): write.sh checks the private key file and
// each preshared key file before it fills them into the config. A damaged
// one is refused with an error that names the file but shows nothing of
// what is in it, and nothing on the node changes. Before, wg read the
// damaged key in the config and quoted it in its error, which reached the
// controller, and under systemd the journal.
func TestDamagedKeyFiles(t *testing.T) {
	for shellName, shell := range nodetest.Shells(t) {
		for _, w := range keyWrites {
			for _, file := range []string{"private key", "preshared key"} {
				for variant := range damage(secret("x")) {
					t.Run(shellName+"/"+w.name+"/"+file+"/"+variant, func(t *testing.T) {
						e, priv, psk := upWithPSK(t, shell, w.service)
						name, key := "wg-lab.key", priv
						if file == "preshared key" {
							name, key = "wg-lab.psk.nas", psk
						}
						e.WriteFile(name, damage(key)[variant])
						conf, _ := os.ReadFile(filepath.Join(e.Dir, "wg-lab.conf"))
						before := e.Log()
						_, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true), Mode: w.mode})
						if err == nil {
							t.Fatal("Write took a damaged key file")
						}
						msg := err.Error()
						if !strings.Contains(msg, filepath.Join(e.Dir, name)) || !strings.Contains(msg, "doesn't hold a valid "+file) {
							t.Errorf("the error doesn't name %s: %v", name, err)
						}
						for _, s := range []string{key[:16], key[len(key)-16:], "TRAILING", "SECOND-LINE"} {
							if strings.Contains(msg, s) {
								t.Errorf("the error shows %q from the key file: %v", s, err)
							}
						}
						if now, _ := os.ReadFile(filepath.Join(e.Dir, "wg-lab.conf")); string(now) != string(conf) {
							t.Errorf("the config changed:\n%s", now)
						}
						for _, call := range []string{"wg syncconf", "wg-quick up", "systemctl restart", "systemd-run"} {
							if strings.Contains(strings.TrimPrefix(e.Log(), before), call) {
								t.Errorf("Write went on to %s:\n%s", call, strings.TrimPrefix(e.Log(), before))
							}
						}
						if j, _ := os.ReadFile(filepath.Join(e.Stub, "journal")); strings.Contains(string(j), key[:16]) {
							t.Errorf("the key went to the journal:\n%s", j)
						}
					})
				}
			}
		}
	}
}

// TestKeyFilesWgTakes: a key followed by a carriage return, or by spaces,
// is one wg reads (Stage 0.2 item 4), so write.sh takes it too.
func TestKeyFilesWgTakes(t *testing.T) {
	for shellName, shell := range nodetest.Shells(t) {
		for _, w := range keyWrites {
			for _, end := range []string{"\r\n", "  \n", ""} {
				t.Run(shellName+"/"+w.name+"/"+strings.NewReplacer("\r", "CR", " ", "space", "\n", "LF").Replace(end), func(t *testing.T) {
					e, priv, psk := upWithPSK(t, shell, w.service)
					e.WriteFile("wg-lab.key", priv+end)
					e.WriteFile("wg-lab.psk.nas", psk+end)
					if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true), Mode: w.mode}); err != nil {
						t.Fatal(err)
					}
				})
			}
		}
	}
}

// TestKeyQuotesHidden (CF-24): should wg still quote a key, say because the
// file changed after write.sh checked it, write.sh hides the quote in what
// it sends back: wg's own error in live mode and from wg-quick, and the
// unit's journal lines under systemd. The rest of the message stays.
func TestKeyQuotesHidden(t *testing.T) {
	for shellName, shell := range nodetest.Shells(t) {
		for _, w := range keyWrites {
			for refuse, want := range map[string]string{
				"key":  "Key is not the correct length or format (wglink hid the value)",
				"line": "Line unrecognized (wglink hid the line)",
			} {
				t.Run(shellName+"/"+w.name+"/"+refuse, func(t *testing.T) {
					e, priv, _ := upWithPSK(t, shell, w.service)
					e.WriteStub("wg-refuses", refuse)
					_, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true), Mode: w.mode})
					if err == nil {
						t.Fatal("Write succeeded though wg refused the key")
					}
					if msg := err.Error(); !strings.Contains(msg, want) || strings.Contains(msg, priv[:16]) || strings.Contains(msg, priv[len(priv)-16:]) {
						t.Errorf("want %q and no key in the error: %v", want, err)
					}
				})
			}
		}
	}
}

// TestHideKeys runs lib.sh's hide_keys and keyless under every shell and
// userland, on the messages Stage 0.2 item 4 saw wg print, word for word.
func TestHideKeys(t *testing.T) {
	lib, err := scripts.ReadFile("scripts/lib.sh")
	if err != nil {
		t.Fatal(err)
	}
	in := strings.Join([]string{
		"Key is not the correct length or format: `wFpvEz+k8LliiI6n+RgWrQqf90ZyFUWJQrpvPEtv!!!='",
		"Configuration parsing error",
		"Line unrecognized: `SECOND-LINE-OF-THE-FILEwFpvEz+k8LliiI6n+RgWrQqf90ZyFUWJQrpvPEtvkWY='",
		"Dec 04 18:40:11 runner wg-quick[4633]: Key is not the correct length or format: `KBjQm2S7wFpvEz+k8LliiI6n+RgWrQqf90ZyFUW!!!='",
		"[#] wg setconf wge /dev/fd/63",
		"wg: Key is not the correct length or format",
		"Key is not the correct length or format: `a`b'c' and more'",
		// A damaged key file is often not valid UTF-8, and in a UTF-8
		// locale GNU sed's ".*" doesn't match such a byte.
		"Key is not the correct length or format: `SECRETabc\xe9SECRETdef='",
		"Line unrecognized: `PresharedKey=SECRET\xfftail'",
	}, "\n") + "\n"
	want := strings.Join([]string{
		"Key is not the correct length or format (wglink hid the value)",
		"Configuration parsing error",
		"Line unrecognized (wglink hid the line)",
		"Dec 04 18:40:11 runner wg-quick[4633]: Key is not the correct length or format (wglink hid the value)",
		"[#] wg setconf wge /dev/fd/63",
		"wg: Key is not the correct length or format",
		"Key is not the correct length or format (wglink hid the value)",
		"Key is not the correct length or format (wglink hid the value)",
		"Line unrecognized (wglink hid the line)",
	}, "\n") + "\n"
	for _, userland := range nodetest.Userlands() {
		for shellName, shell := range nodetest.Shells(t) {
			t.Run(userland+"/"+shellName, func(t *testing.T) {
				nodetest.NeedStubs(t, shell)
				// SSH passes the controller's locale on, often a UTF-8 one.
				for _, locale := range []string{"", "C.UTF-8"} {
					f := nodetest.NewIn(t, shell, 0, userland)
					if locale != "" {
						f.SetEnv("LC_ALL", locale)
					}
					got, err := f.Runner().Run(ctx, []string{"sh", "-c", string(lib) + "\nhide_keys"}, []byte(in))
					if err != nil || string(got) != want {
						t.Errorf("hide_keys with LC_ALL=%s: %v\n%s\nwant:\n%s", locale, err, got, want)
					}
				}
				f := nodetest.NewIn(t, shell, 0, userland)
				// keyless: what the command prints, on either stream, goes to
				// stderr through hide_keys; its exit status; under set -e, as
				// scripts run.
				script := "set -eu\numask 077\nWG_DIR=" + runner.Quote([]string{f.Dir}) + "\nWG_IFACE=wg-lab\n" + string(lib) + `
keyless sh -c 'echo out; printf "%s\n" "$1" >&2; exit 3' sh "Line unrecognized: ` + "\\`" + `secret'" || echo "status $?"
keyless sh -c 'echo quiet'
keyless sh -c 'exit 4'
echo "not reached"
`
				out, err := f.Runner().Run(ctx, []string{"sh", "-c", script}, nil)
				if want := "status 3\n"; string(out) != want {
					t.Errorf("keyless printed %q, want %q", out, want)
				}
				var ee *runner.ExitError
				if !errors.As(err, &ee) || ee.Code != 4 || ee.Stderr != "out\nLine unrecognized (wglink hid the line)\nquiet\n" {
					t.Errorf("keyless: %#v", err)
				}
			})
		}
	}
}
