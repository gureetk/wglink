// Package knownfail marks tests that show a bug which is not fixed yet.
//
// A marked test runs as usual, and declares how it fails while the bug is
// there: the text its failure messages contain, or the panic it ends in.
// While it fails only in that way, the failure turns into a skip that names
// the finding, so CI stays green. Any other failure fails the test as usual:
// a message without the declared text, a panic the marker doesn't declare,
// a fake's leak report, a fixture that can't be built. Once the bug is fixed
// the test fails until the marker is removed, so the fix and the marker's
// removal land together. With WGLINK_KNOWN_FAILURES=fail marked tests fail
// instead of skipping, to show them red.
package knownfail

import (
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
)

// Env is the variable that makes known failures fail instead of skip.
const Env = "WGLINK_KNOWN_FAILURES"

// Want declares how a marked check fails today. Each failure the check
// reports must have one of Messages in the first line of its message, and a
// panic must have Panic in its value's text. A check may report several
// failures, and may report some and then panic; every one must match.
type Want struct {
	Messages []string
	Panic    string
}

// Message declares failures whose first line contains one of texts.
func Message(texts ...string) Want { return Want{Messages: texts} }

// Panic declares a panic whose value's text contains text.
func Panic(text string) Want { return Want{Panic: text} }

// OrPanic adds a declared panic to w.
func (w Want) OrPanic(text string) Want {
	w.Panic = text
	return w
}

func (w Want) String() string {
	var parts []string
	for _, m := range w.Messages {
		parts = append(parts, fmt.Sprintf("a message with %q", m))
	}
	if w.Panic != "" {
		parts = append(parts, fmt.Sprintf("a panic with %q", w.Panic))
	}
	return strings.Join(parts, " or ")
}

// matches reports whether a failure is one w declares.
func (w Want) matches(f failure) bool {
	if f.panic {
		return w.Panic != "" && strings.Contains(f.value, w.Panic)
	}
	first, _, _ := strings.Cut(f.msg, "\n")
	for _, m := range w.Messages {
		if strings.Contains(first, m) {
			return true
		}
	}
	return false
}

// Run runs fn as a check that is known to fail because of finding id (such
// as "CF-01"), due to be fixed in the given stage of the hardening plan, and
// fails today as want declares.
//
// If every failure fn reports matches want, t is skipped with "known
// failure id (Stage N)" and the reasons, or failed with them when
// WGLINK_KNOWN_FAILURES is "fail". If fn reports any other failure, or
// panics in a way want doesn't declare, t fails in every mode. If fn
// passes, t fails with "id now passes; remove the known-failure marker". If
// fn skips, t skips. fn should create what it needs from the t it is given;
// Cleanup, TempDir and Setenv reach the real test, and reports from
// cleanups go to the real test as usual.
func Run(t testing.TB, id string, stage int, want Want, fn func(t testing.TB)) {
	t.Helper()
	RunIf(t, true, id, stage, want, fn)
}

// RunIf is Run when known is true. Otherwise fn runs as an ordinary check,
// for a failure that only shows in some environments.
func RunIf(t testing.TB, known bool, id string, stage int, want Want, fn func(t testing.TB)) {
	t.Helper()
	if !known {
		fn(t)
		return
	}
	if len(want.Messages) == 0 && want.Panic == "" || containsEmpty(want.Messages) {
		t.Fatalf("knownfail: the marker for %s must declare how the check fails today, with non-empty texts", id)
	}
	r := &recorder{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if v := recover(); v != nil {
				r.mu.Lock()
				r.failures = append(r.failures, failure{
					panic: true,
					value: fmt.Sprint(v),
					msg:   fmt.Sprintf("panic: %v\n%s", v, debug.Stack()),
				})
				r.mu.Unlock()
			}
		}()
		fn(r)
	}()
	<-done
	r.mu.Lock()
	r.finished = true
	failures, skipped, skipMsg := r.failures, r.skipped, r.skipMsg
	r.mu.Unlock()

	label := fmt.Sprintf("known failure %s (Stage %d)", id, stage)
	var declared, other []string
	for _, f := range failures {
		msg := f.msg
		if msg == "" {
			msg = "(failed with no message)"
		}
		if want.matches(f) {
			declared = append(declared, msg)
		} else {
			other = append(other, msg)
		}
	}
	switch {
	case len(other) > 0:
		t.Errorf("a check marked as %s failed in a way the marker doesn't declare (want %s):\n%s",
			label, want, strings.Join(other, "\n"))
		if len(declared) > 0 {
			t.Logf("its declared failures:\n%s", strings.Join(declared, "\n"))
		}
	case len(declared) > 0 && os.Getenv(Env) == "fail":
		t.Errorf("%s:\n%s", label, strings.Join(declared, "\n"))
	case len(declared) > 0:
		t.Skipf("%s:\n%s", label, strings.Join(declared, "\n"))
	case skipped:
		t.Skipf("%s", skipMsg)
	default:
		t.Fatalf("%s now passes; remove the known-failure marker", id)
	}
}

func containsEmpty(texts []string) bool {
	for _, s := range texts {
		if s == "" {
			return true
		}
	}
	return false
}

// failure is one failure fn reported, or its panic.
type failure struct {
	msg   string
	panic bool
	value string // the panic's value, as text
}

// recorder collects what fn reports instead of passing it to the test. Once
// fn has returned, reports from cleanups go to the test as usual.
type recorder struct {
	testing.TB
	mu                sync.Mutex
	failures          []failure
	skipped, finished bool
	skipMsg           string
}

func (r *recorder) report(stop bool, msg string) {
	r.mu.Lock()
	if r.finished {
		r.mu.Unlock()
		if msg != "" {
			r.TB.Error(strings.TrimSuffix(msg, "\n"))
		} else {
			r.TB.Fail()
		}
		if stop {
			r.TB.FailNow()
		}
		return
	}
	r.failures = append(r.failures, failure{msg: strings.TrimSuffix(msg, "\n")})
	r.mu.Unlock()
	if stop {
		runtime.Goexit()
	}
}

func (r *recorder) Helper() {}

func (r *recorder) Fail()             { r.report(false, "") }
func (r *recorder) FailNow()          { r.report(true, "") }
func (r *recorder) Error(args ...any) { r.report(false, fmt.Sprintln(args...)) }
func (r *recorder) Errorf(format string, args ...any) {
	r.report(false, fmt.Sprintf(format, args...))
}
func (r *recorder) Fatal(args ...any) { r.report(true, fmt.Sprintln(args...)) }
func (r *recorder) Fatalf(format string, args ...any) {
	r.report(true, fmt.Sprintf(format, args...))
}

func (r *recorder) Failed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finished {
		return r.TB.Failed()
	}
	return len(r.failures) > 0
}

func (r *recorder) Skip(args ...any)                 { r.skip(fmt.Sprintln(args...)) }
func (r *recorder) Skipf(format string, args ...any) { r.skip(fmt.Sprintf(format, args...)) }
func (r *recorder) SkipNow()                         { r.skip("") }

func (r *recorder) skip(msg string) {
	r.mu.Lock()
	if r.finished {
		r.mu.Unlock()
		r.TB.Skip(msg)
		return
	}
	r.skipped = true
	r.skipMsg = msg
	r.mu.Unlock()
	runtime.Goexit()
}

func (r *recorder) Skipped() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finished {
		return r.TB.Skipped()
	}
	return r.skipped
}
