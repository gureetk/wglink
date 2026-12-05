package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runCLIFrom runs wglink with stdin read from f, as a shell redirection
// gives it.
func runCLIFrom(f *os.File, args ...string) (string, error) {
	var out bytes.Buffer
	root := newRoot("v1.2.3")
	root.SetOut(&out)
	root.SetErr(io.Discard)
	root.SetIn(f)
	root.SetArgs(append([]string{}, args...))
	err := root.Execute()
	return out.String(), err
}

// TestNoTerminalNoQuestion: a command that asks before it changes anything
// stops and names --yes when its standard input isn't a terminal: a pipe,
// and also /dev/null, as in a cron job or a CI step (Stage 3 sign-off,
// suggestion 2). Before, /dev/null passed for a terminal, being a character
// device: the command asked, read the end of the file, said "Nothing
// changed." or "Nothing saved." and exited 0.
func TestNoTerminalNoQuestion(t *testing.T) {
	const want = "not asking for confirmation without a terminal; add --yes"
	dir, fakes := fakeLab(t)
	wg(t, dir, "connect", "pve1", "nas", "--name", "lab")
	stdins := map[string]func(t *testing.T) *os.File{
		"/dev/null": func(t *testing.T) *os.File {
			f, err := os.Open(os.DevNull)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.Close() })
			return f
		},
		"a pipe": func(t *testing.T) *os.File {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			w.Close()
			t.Cleanup(func() { r.Close() })
			return r
		},
	}
	for name, stdin := range stdins {
		t.Run("apply from "+name, func(t *testing.T) {
			out, err := runCLIFrom(stdin(t), "--dir", dir, "apply")
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("apply: %v\n%s", err, out)
			}
			if conf := filepath.Join(fakes["pve1"].Dir, "wg-lab.conf"); exists(conf) {
				t.Errorf("apply wrote %s", conf)
			}
		})
	}

	wg(t, dir, "apply", "--yes")
	path := filepath.Join(dir, "wglink.state.json")
	applied, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// With nas out of reach, rebuild asks before it saves.
	fakes["nas"].Fail("ssh: connect to host nas port 22: Connection refused")
	for name, stdin := range stdins {
		t.Run("state rebuild from "+name, func(t *testing.T) {
			out, err := runCLIFrom(stdin(t), "--dir", dir, "state", "rebuild")
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("state rebuild: %v\n%s", err, out)
			}
			if got, _ := os.ReadFile(path); !bytes.Equal(got, applied) || len(backups(t, dir)) != 0 {
				t.Errorf("state rebuild changed the state file or kept a copy: %v", backups(t, dir))
			}
		})
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
