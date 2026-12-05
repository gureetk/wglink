package node

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/wgconf"
)

// CF-03: probe and status send only configs wglink wrote, and only the lines
// it writes in them; every script runs in the C locale. mask_test.go has the
// table of configs.

// TestScriptsRunInTheCLocale: SSH passes the controller's locale on to the
// node, and GNU sed and awk match differently in a UTF-8 one, so every script
// sets LC_ALL=C for itself and the tools it runs.
func TestScriptsRunInTheCLocale(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubs(t, shell)
			// With LC_ALL passed on, and with only LANG and LC_CTYPE.
			for _, withLCAll := range []bool{true, false} {
				f := nodetest.New(t, shell, 0)
				if withLCAll {
					f.SetEnv("LC_ALL", "C.UTF-8")
				}
				f.SetEnv("LANG", "C.UTF-8")
				f.SetEnv("LC_CTYPE", "C.UTF-8")
				script, err := build("probe", map[string]string{"WG_DIR": f.Dir, "WG_SERVICE": "none", "WG_IFACES": ""})
				if err != nil {
					t.Fatal(err)
				}
				script = append(bytes.TrimSuffix(script, []byte("main\n")), `printf 'own %s\n' "$LC_ALL"; sh -c 'printf "child %s\n" "$LC_ALL"'`+"\n"...)
				out, err := f.Runner().Run(ctx, []string{"sh", "-s"}, script)
				if err != nil {
					t.Fatal(err)
				}
				if string(out) != "own C\nchild C\n" {
					t.Errorf("LC_ALL passed on %v: the script ran with:\n%s", withLCAll, out)
				}
			}
		})
	}
}

// TestProbeSendsOnlyManagedConfigs: for a config wglink didn't write, the
// probe says only that it exists and isn't wglink's, and which public key
// its private key has. Plan needs no more: it asks for --adopt.
func TestProbeSendsOnlyManagedConfigs(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubbedIP(t, shell)
			e := setup(t, shell, "none")
			e.n.EnsureKey(ctx, "wg-lab")
			if err := e.n.SetPSKs(ctx, "wg-lab", map[string]string{"nas": secret("psk nas")}); err != nil {
				t.Fatal(err)
			}
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(true)}); err != nil {
				t.Fatal(err)
			}
			// wg0 is the admin's own, with a key file wglink would use.
			os.WriteFile(filepath.Join(e.Dir, "wg0.conf"), []byte("[Interface]\nPrivateKey = priv00000000000000000000000000000000000009A=\nAddress = 10.0.0.1/24\nPostUp = notify --token=TOKEN\n\n[Peer]\n# laptop\nPublicKey = "+keyB+"\nPresharedKey = "+secret("psk laptop")+"\nAllowedIPs = 10.0.0.2/32\n"), 0o600)
			os.WriteFile(filepath.Join(e.Dir, "wg0.key"), []byte("priv00000000000000000000000000000000000009A=\n"), 0o600)
			e.SetUp("wg0", false)

			f, err := e.n.Probe(ctx, []string{"wg-lab", "wg0"})
			if err != nil {
				t.Fatal(err)
			}
			lab := f.Ifaces["wg-lab"]
			if lab.Conf != ConfManaged || wgconf.Hash(lab.Config) != wgconf.Hash(rendered(true)) || lab.PSKConf["nas"] == "" || lab.PSKConf["nas"] != lab.PSKFile["nas"] {
				t.Errorf("wg-lab = %+v", lab)
			}
			wg0 := f.Ifaces["wg0"]
			if wg0.Conf != ConfUnmanaged || wg0.Config != nil || len(wg0.PSKConf) != 0 || !wg0.Up {
				t.Errorf("wg0 = %+v", wg0)
			}
			if wg0.ConfPub != "pub000000000000000000000000000000000000009A=" {
				t.Errorf("wg0's config key = %q", wg0.ConfPub)
			}
		})
	}
}

// TestStatusSendsOnlyManagedConfigs: status, asked about names or about
// every interface, sends no config wglink didn't write.
func TestStatusSendsOnlyManagedConfigs(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubbedIP(t, shell)
			e := setup(t, shell, "none")
			e.n.EnsureKey(ctx, "wg-lab")
			if _, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false)}); err != nil {
				t.Fatal(err)
			}
			e.WriteStub("dump.wg-lab", "priv00000000000000000000000000000000000001A=\t"+pubOf1+"\t51820\toff\n")
			e.SetUp("wg0", false)
			e.WriteStub("dump.wg0", "priv00000000000000000000000000000000000009A=\tpub000000000000000000000000000000000000009A=\t51000\toff\n")
			os.WriteFile(filepath.Join(e.Dir, "wg0.conf"), []byte("[Interface]\nAddress = 10.0.0.1/24\nPostUp = notify --token=TOKEN\n"), 0o600)
			for _, ifaces := range [][]string{{"wg-lab", "wg0"}, AllInterfaces} {
				st, err := e.n.Status(ctx, ifaces, nil)
				if err != nil {
					t.Fatal(err)
				}
				if lab := st.Ifaces["wg-lab"]; lab == nil || wgconf.Hash(lab.Config) != wgconf.Hash(rendered(false)) {
					t.Errorf("%v: wg-lab = %+v", ifaces, lab)
				}
				if wg0 := st.Ifaces["wg0"]; wg0 == nil || !wg0.Up || wg0.ListenPort != 51000 || wg0.Config != nil {
					t.Errorf("%v: wg0 = %+v", ifaces, wg0)
				}
			}
		})
	}
}

// TestWritePrintsThePublicForm: write.sh reports the file it wrote in the
// form that hashes as the rendered config, also for a hub with preshared
// keys, so apply's check of the written file passes.
func TestWritePrintsThePublicForm(t *testing.T) {
	for name, shell := range nodetest.Shells(t) {
		t.Run(name, func(t *testing.T) {
			nodetest.NeedStubbedIP(t, shell)
			e := setup(t, shell, "none")
			e.n.EnsureKey(ctx, "wg-lab")
			if err := e.n.SetPSKs(ctx, "wg-lab", map[string]string{"nas": secret("psk nas"), "vps": secret("psk vps")}); err != nil {
				t.Fatal(err)
			}
			got, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: maskHub})
			if err != nil {
				t.Fatal(err)
			}
			if wgconf.Hash(got) != wgconf.Hash(maskHub) || strings.Contains(string(got), wgconf.HiddenLine) {
				t.Errorf("write printed:\n%s", got)
			}
		})
	}
}

// TestFailedStartSendsOnlyItsJournal: when the unit fails to start,
// write.sh sends the journal lines of that start alone. wg-quick writes
// each hook it runs to the unit's journal ("[#] HOOK"), so an earlier start
// of a config wglink didn't write, as before --adopt replaces it, left that
// config's hooks there, and they used to reach the controller among the
// unit's last 15 lines (sign-off 1b, change 3). When the start never
// began, nothing of the journal is sent.
func TestFailedStartSendsOnlyItsJournal(t *testing.T) {
	tok := token("hook in the admin's config")
	hand := "[Interface]\nPrivateKey = " + secret("admin's key") + "\nAddress = 10.99.0.1/24\nListenPort = 51820\n" +
		"PostUp = curl -s -H 'Authorization: Bearer " + tok + "' https://ddns.example.invalid/update\n"
	for name, shell := range nodetest.Shells(t) {
		for _, c := range []struct {
			name   string
			up     bool   // the admin's unit still runs, so write.sh restarts it
			stub   string // what makes the start fail
			ownLog bool   // whether the failed start wrote to the journal
		}{
			{"restart fails", true, "fail", true},
			{"start fails", false, "fail", true},
			{"restart never starts", true, "refuse-start", false},
			{"start never starts", false, "refuse-start", false},
		} {
			t.Run(name+"/"+c.name, func(t *testing.T) {
				nodetest.NeedStubbedIP(t, shell)
				e := setup(t, shell, "systemd")
				if _, _, err := e.n.EnsureKey(ctx, "wg-lab"); err != nil {
					t.Fatal(err)
				}
				// The admin's own config, started by systemd: its hook
				// is in the unit's journal.
				e.WriteFile("wg-lab.conf", hand)
				e.Systemctl("restart", "wg-quick@wg-lab.service")
				if !c.up {
					e.Systemctl("disable", "wg-quick@wg-lab.service")
				}
				if j, _ := os.ReadFile(filepath.Join(e.Stub, "journal")); !strings.Contains(string(j), tok) {
					t.Fatalf("the hook isn't in the journal:\n%s", j)
				}
				e.WriteStub(c.stub, "")
				_, err := e.n.Write(ctx, Write{Iface: "wg-lab", Config: rendered(false), Mode: wgconf.Restart, Adopt: true})
				if err == nil {
					t.Fatal("Write succeeded though the unit failed")
				}
				msg := err.Error()
				if strings.Contains(msg, tok) {
					t.Errorf("the admin's hook reached the controller: %v", err)
				}
				if !strings.Contains(msg, "wg-quick@wg-lab.service failed to start") {
					t.Errorf("the error doesn't say the unit failed: %v", err)
				}
				if got := strings.Contains(msg, "journal: handshake failed"); got != c.ownLog {
					t.Errorf("the failed start's own journal line sent: %v, want %v: %v", got, c.ownLog, err)
				}
				if !c.ownLog && strings.Contains(msg, "wg-quick[1]") {
					t.Errorf("journal lines of an earlier start sent: %v", err)
				}
			})
		}
	}
}
