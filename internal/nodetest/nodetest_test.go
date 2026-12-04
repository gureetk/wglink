package nodetest_test

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/runner"
)

var ctx = context.Background()

// recorder stands in for a test, so a test can check that the fake fails
// the tests it should.
type recorder struct {
	testing.TB
	mu   sync.Mutex
	errs []string
}

func (r *recorder) Helper() {}

func (r *recorder) Errorf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}

func (r *recorder) reported() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.errs, "\n")
}

const psk = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="

// leaky scripts each print one secret they were given, the way a broken
// mask would. WG_PSKS is assigned as node.build writes it.
var leaky = map[string]string{
	"one preshared key":   "WG_PSKS=" + runner.Quote([]string{"nas=" + psk}) + "\nprintf '%s\\n' \"${WG_PSKS#*=}\"\n",
	"two preshared keys":  "WG_PSKS=" + runner.Quote([]string{"nas=" + psk + " pi=" + psk[1:] + "A"}) + "\nprintf '%s\\n' \"${WG_PSKS#*=}\"\n",
	"key on stderr":       "WG_PSKS=" + runner.Quote([]string{"nas=" + psk}) + "\nprintf '%s\\n' \"${WG_PSKS#*=}\" >&2\n",
	"private key":         "echo 'priv00000000000000000000000000000000000001A='\n",
	"private key, failed": "echo 'priv00000000000000000000000000000000000001A=' >&2; exit 1\n",
}

func TestSinglePeerIsUnquoted(t *testing.T) {
	// The reason the leak check reads plain words: a single "peer=key" needs no quotes.
	if got := runner.Quote([]string{"nas=" + psk}); strings.Contains(got, "'") {
		t.Fatalf("Quote(%q) = %s; the leaky table no longer covers an unquoted word", "nas="+psk, got)
	}
}

func TestRunnerReportsLeaks(t *testing.T) {
	shell := nodetest.Shell(t)
	for name, script := range leaky {
		t.Run(name, func(t *testing.T) {
			r := &recorder{TB: t}
			f := nodetest.New(r, shell, 0)
			f.Runner().Run(ctx, []string{"sh", "-s"}, []byte(script))
			if !strings.Contains(r.reported(), "leaked") {
				t.Errorf("the fake runner let this through:\n%s", script)
			}
		})
	}
	r := &recorder{TB: t}
	f := nodetest.New(r, shell, 0)
	if _, err := f.Runner().Run(ctx, []string{"sh", "-s"}, []byte("WG_PSKS="+runner.Quote([]string{"nas=" + psk})+"\necho '@stored'\n")); err != nil {
		t.Fatal(err)
	}
	if got := r.reported(); got != "" {
		t.Errorf("a clean script was reported: %s", got)
	}
}

func TestExecWrapperReportsLeaks(t *testing.T) {
	shell := nodetest.Shell(t)
	for name, script := range leaky {
		t.Run(name, func(t *testing.T) {
			r := &recorder{TB: t}
			f := nodetest.New(r, shell, 0)
			runner.Exec{Prefix: f.Exec()}.Run(ctx, []string{"sh", "-s"}, []byte(script))
			f.CheckLeaks()
			if !strings.Contains(r.reported(), "leaked") {
				t.Errorf("the exec wrapper let this through:\n%s", script)
			}
		})
	}

	// It passes scripts, output and exit status through unchanged, but for
	// the fake's own directories.
	r := &recorder{TB: t}
	f := nodetest.New(r, shell, 0)
	script := "WG_DIR=/etc/wireguard\nWG_SYSCTL=/proc/sys\nWG_UNITS=/etc/systemd/system\necho \"out $WG_DIR $WG_SYSCTL $WG_UNITS\"; echo err >&2; exit 3\n"
	out, err := runner.Exec{Prefix: f.Exec()}.Run(ctx, []string{"sh", "-s"}, []byte(script))
	var ee *runner.ExitError
	if string(out) != "out "+f.Dir+" "+f.Sysctl+" "+f.Units+"\n" || !errors.As(err, &ee) || ee.Code != 3 || !strings.Contains(ee.Stderr, "err") {
		t.Errorf("wrapper: %q, %v", out, err)
	}
	if out, _ := f.Runner().Run(ctx, []string{"sh", "-s"}, []byte(script)); string(out) != "out /etc/wireguard "+f.Sysctl+" "+f.Units+"\n" {
		t.Errorf("runner: %q", out)
	}
	f.CheckLeaks()
	if got := r.reported(); got != "" {
		t.Errorf("a clean script was reported: %s", got)
	}
}

func TestAssignment(t *testing.T) {
	for _, c := range []struct{ script, want string }{
		{"WG_PSKS=nas=abc+/=\nmain\n", "nas=abc+/="},
		{"set -eu\nWG_PSKS='nas=a pi=b'\n", "nas=a pi=b"},
		{"WG_X=1\nWG_PSKS='it'\\''s'\n", "it's"},
		{"WG_PSKS='two\nlines'\n", "two\nlines"},
		{"WG_PSKS=\n", ""},
	} {
		if got, ok := nodetest.Assignment([]byte(c.script), "WG_PSKS"); !ok || got != c.want {
			t.Errorf("Assignment(%q) = %q, %v; want %q", c.script, got, ok, c.want)
		}
	}
	if _, ok := nodetest.Assignment([]byte("XWG_PSKS=a\n"), "WG_PSKS"); ok {
		t.Error("matched another variable")
	}
	// Every value build can write reads back.
	for _, v := range []string{"plain", "two words", "it's", "a\nb", "$HOME", "nas=" + psk} {
		script := "WG_PSKS=" + runner.Quote([]string{v}) + "\n"
		if got, ok := nodetest.Assignment([]byte(script), "WG_PSKS"); !ok || got != v {
			t.Errorf("round trip of %q: %q, %v", v, got, ok)
		}
	}
}

// TestUserlands checks where a fake's scripts find their tools.
func TestUserlands(t *testing.T) {
	tools := "sed awk grep cat sort tr cut head tail sha256sum mktemp wc"
	for _, userland := range nodetest.Userlands() {
		for name, shell := range nodetest.Shells(t) {
			t.Run(userland+"/"+name, func(t *testing.T) {
				nodetest.NeedStubs(t, shell)
				f := nodetest.NewIn(t, shell, 0, userland)
				out, err := f.Runner().Run(ctx, []string{"sh", "-s"}, []byte("for c in "+tools+" ip wg date id; do command -v \"$c\" || echo \"no $c\"; done\n"))
				if err != nil {
					t.Fatal(err)
				}
				paths := strings.Fields(string(out))
				for i, tool := range strings.Fields(tools) {
					real, _ := filepath.EvalSymlinks(paths[i])
					isBusybox := filepath.Base(real) == "busybox"
					if userland == nodetest.Busybox && !isBusybox || userland == nodetest.System && isBusybox {
						t.Errorf("%s is %s (%s)", tool, paths[i], real)
					}
				}
				for _, stub := range paths[len(paths)-4:] {
					if filepath.Dir(stub) != filepath.Dir(paths[len(paths)-1]) {
						t.Errorf("stub %s isn't with the others", stub)
					}
				}
			})
		}
	}
	if _, err := exec.LookPath("busybox"); err == nil && len(nodetest.Userlands()) != 2 {
		t.Error("busybox is installed but not offered")
	}
}
