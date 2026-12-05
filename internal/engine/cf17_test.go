package engine

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/gureetk/wglink/internal/wgconf"
)

// otherPhoneKey is a second key pair's public key for phone.
var otherPhoneKey = func() string {
	_, pub, err := wgconf.GenerateKey()
	if err != nil {
		panic(err)
	}
	return pub
}()

// taken is a delivery that takes the config as it comes, for tests that
// only read it.
var taken Deliver = func(*Exported) error { return nil }

// TestExportDeliversFirst (CF-17): the config is delivered before any peer
// stores its preshared key, and before the state file or wglink.yaml
// changes; once it is, all of that happens.
func TestExportDeliversFirst(t *testing.T) {
	for _, newKey := range []bool{false, true} {
		t.Run(map[bool]string{false: "export", true: "a new key"}[newKey], func(t *testing.T) {
			l := newLab(t, "pve1", "nas")
			yaml := strings.Replace(withPhone(phoneKey, "pve1, nas, phone"), "lab: {", "lab: {psk: true, ", 1)
			l.apply(yaml, Options{})
			inv, st := l.files()
			nothingYet := func(*Exported) error {
				if i, s := l.files(); !bytes.Equal(i, inv) || !bytes.Equal(s, st) || l.psk("pve1", "phone") != "" || l.psk("nas", "phone") != "" {
					t.Error("something was stored or recorded before the config was delivered")
				}
				return nil
			}
			s := l.session(yaml)
			var ex *Exported
			var err error
			if newKey {
				ex, err = s.ExportNewKey(ctx, "lab", "phone", otherPhoneKey, nothingYet)
			} else {
				ex, err = s.Export(ctx, "lab", "phone", nothingYet)
			}
			if err != nil {
				t.Fatal(err)
			}
			if l.psk("pve1", "phone") != ex.PSKs["pve1"] || l.psk("nas", "phone") != ex.PSKs["nas"] {
				t.Error("the peers didn't store their keys")
			}
			if i, s := l.files(); bytes.Equal(s, st) || newKey != !bytes.Equal(i, inv) {
				t.Error("the export wasn't recorded as it should be")
			}
		})
	}
}

// TestExportThatIsNotDelivered: a delivery that fails leaves everything as
// it was, and says so.
func TestExportThatIsNotDelivered(t *testing.T) {
	for _, newKey := range []bool{false, true} {
		t.Run(map[bool]string{false: "export", true: "a new key"}[newKey], func(t *testing.T) {
			l := newLab(t, "pve1", "nas")
			yaml := strings.Replace(withPhone(phoneKey, "pve1, nas, phone"), "lab: {", "lab: {psk: true, ", 1)
			l.apply(yaml, Options{})
			inv, st := l.files()
			fails := func(*Exported) error { return errors.New("couldn't write the config: disk full (injected)") }
			s := l.session(yaml)
			var ex *Exported
			var err error
			if newKey {
				ex, err = s.ExportNewKey(ctx, "lab", "phone", otherPhoneKey, fails)
			} else {
				ex, err = s.Export(ctx, "lab", "phone", fails)
			}
			if err == nil || !strings.Contains(err.Error(), "disk full (injected); wglink stored and recorded nothing, so run the export again") || ex != nil {
				t.Fatalf("export = %v, %v", ex, err)
			}
			if i, s := l.files(); !bytes.Equal(i, inv) || !bytes.Equal(s, st) || l.psk("pve1", "phone") != "" || l.psk("nas", "phone") != "" {
				t.Error("an export that wasn't delivered changed something")
			}
		})
	}
}
