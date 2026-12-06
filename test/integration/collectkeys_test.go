//go:build integration

package integration

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestNodeKeys reads a WireGuard directory as collectKeys reads a node's,
// without the lab, as the test user. A file that goes away between the
// listing and the read, as when a killed apply's node script ends late, is
// no error. A file it can't read fails it, and the error names the file
// and holds none of the keys read before: CI logs are public.
func TestNodeKeys(t *testing.T) {
	newKey := func() string {
		b := make([]byte, 32)
		rand.Read(b)
		return base64.StdEncoding.EncodeToString(b)
	}
	// Each file's key, and the file collectKeys must find it in.
	keys := map[string]string{}
	key := func(file string) string {
		k := newKey()
		keys[k] = file
		return k
	}
	dir := t.TempDir()
	files := map[string]string{
		"wg-lab.key":       key("wg-lab.key") + "\n",
		"wg-lab.conf":      "[Interface]\nPrivateKey = " + key("wg-lab.conf") + "\n\n[Peer]\nPublicKey = " + newKey() + "\nPresharedKey = " + key("wg-lab.conf") + "\n",
		"wg-lab.psk.bravo": key("wg-lab.psk.bravo") + "\n",
		".wg-lab.strip":    "[Interface]\nPrivateKey=" + key(".wg-lab.strip") + "\n",
		"wg-other.conf":    "[Interface]\nPrivateKey = " + key("wg-other.conf") + "\n",
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The last file the script reads, in the C locale.
	const last = ".wg-lab.zz"
	lastKey := newKey()

	// A cat that deletes a file named *.gone before it reads it, and fails
	// on one named *.bad.
	bin := t.TempDir()
	realCat, err := exec.LookPath("cat")
	if err != nil {
		t.Fatal(err)
	}
	fake := "#!/bin/sh\nfor a; do\n\tcase $a in\n\t*.gone) rm -f -- \"$a\" ;;\n\t*.bad) echo \"cat: $a: Input/output error\" >&2; exit 1 ;;\n\tesac\ndone\nexec " + realCat + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "cat"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	prefix := []string{"env", "LC_ALL=C", "PATH=" + bin + ":" + os.Getenv("PATH")}

	// check compares what nodeKeys found with the keys in the files of
	// iface's, or of every interface; it names files, never keys.
	check := func(t *testing.T, got map[string]string, iface string) {
		t.Helper()
		for k, file := range keys {
			if iface != "" && !strings.HasPrefix(file, iface+".") && !strings.HasPrefix(file, "."+iface+".") {
				if got[k] != "" {
					t.Errorf("found the key of %s, not one of %s's files, in %s", file, iface, got[k])
				}
			} else if got[k] != file {
				t.Errorf("the key in %s: found in %q", file, got[k])
			}
		}
		for k, file := range got {
			if _, ok := keys[k]; !ok {
				t.Errorf("found a key in %s that isn't one of the files' keys", file)
			}
		}
	}
	// keyFree fails the test if s holds a key, and says which file's.
	keyFree := func(t *testing.T, what, s string) {
		t.Helper()
		for k, file := range keys {
			if strings.Contains(s, k) {
				t.Errorf("%s holds the key of %s", what, file)
			}
		}
		if strings.Contains(s, lastKey) {
			t.Errorf("%s holds the key of %s", what, last)
		}
	}

	t.Run("every file", func(t *testing.T) {
		for _, iface := range []string{"wg-lab", ""} {
			got, err := nodeKeys(nil, dir, iface)
			if err != nil {
				keyFree(t, "the error", err.Error())
				t.Fatalf("iface %q: %s", iface, hideKeys(err.Error()))
			}
			check(t, got, iface)
		}
	})

	t.Run("a file that went away", func(t *testing.T) {
		gone := filepath.Join(dir, last+".gone")
		if err := os.WriteFile(gone, []byte("PrivateKey = "+lastKey+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := nodeKeys(prefix, dir, "wg-lab")
		if err != nil {
			keyFree(t, "the error", err.Error())
			t.Errorf("a file that went away failed the read: %s", hideKeys(err.Error()))
		}
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("the fake cat didn't delete %s: %v", gone, err)
		}
		check(t, got, "wg-lab")
	})

	t.Run("files it can't read", func(t *testing.T) {
		// One before .wg-lab.strip, and one last.
		for _, name := range []string{".wg-lab.bad", last + ".bad"} {
			bad := filepath.Join(dir, name)
			if err := os.WriteFile(bad, []byte("PrivateKey = "+lastKey+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Remove(bad) })
		}
		got, err := nodeKeys(prefix, dir, "wg-lab")
		if err == nil {
			t.Fatal("no error")
		}
		msg := err.Error()
		keyFree(t, "the error", msg)
		for _, name := range []string{".wg-lab.bad", last + ".bad"} {
			if !strings.Contains(msg, name+": Input/output error") {
				t.Errorf("the error doesn't name %s and say why: %s", name, hideKeys(msg))
			}
		}
		// It reads on past the first: .wg-lab.strip's key is there.
		check(t, got, "wg-lab")
	})
}
