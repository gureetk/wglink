// Package knownfail marks tests that show a bug which is not fixed yet.
//
// A marked test runs as usual. While the bug is there its failure turns
// into a skip that names the finding, so CI stays green; once the bug is
// fixed the test fails until the marker is removed, so the fix and the
// marker's removal land together. With WGLINK_KNOWN_FAILURES=fail marked
// tests fail instead of skipping, to show them red.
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

// Run runs fn as a check that is known to fail because of finding id (such
// as "CF-01"), due to be fixed in the given stage of the hardening plan.
//
// If fn reports a failure or panics, t is skipped with "known failure id
// (Stage N)" and the reasons, or failed with them when WGLINK_KNOWN_FAILURES
// is "fail". If fn passes, t fails with "id now passes; remove the
// known-failure marker". If fn skips, t skips. fn should create what it
// needs from the t it is given; Cleanup, TempDir and Setenv reach the real
// test.
func Run(t testing.TB, id string, stage int, fn func(t testing.TB)) {
	t.Helper()
	RunIf(t, true, id, stage, fn)
}

// RunIf is Run when known is true. Otherwise fn runs as an ordinary check,
// for a failure that only shows in some environments.
func RunIf(t testing.TB, known bool, id string, stage int, fn func(t testing.TB)) {
	t.Helper()
	if !known {
		fn(t)
		return
	}
	r := &recorder{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if v := recover(); v != nil {
				r.mu.Lock()
				r.failed = true
				r.msgs = append(r.msgs, fmt.Sprintf("panic: %v\n%s", v, debug.Stack()))
				r.mu.Unlock()
			}
		}()
		fn(r)
	}()
	<-done
	r.mu.Lock()
	r.finished = true
	failed, skipped, msgs := r.failed, r.skipped, strings.Join(r.msgs, "\n")
	r.mu.Unlock()

	label := fmt.Sprintf("known failure %s (Stage %d)", id, stage)
	switch {
	case failed && os.Getenv(Env) == "fail":
		t.Errorf("%s:\n%s", label, msgs)
	case failed:
		t.Skipf("%s:\n%s", label, msgs)
	case skipped:
		t.Skipf("%s", msgs)
	default:
		t.Fatalf("%s now passes; remove the known-failure marker", id)
	}
}

// recorder collects what fn reports instead of passing it to the test. Once
// fn has returned, reports from cleanups go to the test as usual.
type recorder struct {
	testing.TB
	mu                        sync.Mutex
	failed, skipped, finished bool
	msgs                      []string
}

func (r *recorder) report(fail, stop bool, msg string) {
	r.mu.Lock()
	if r.finished {
		r.mu.Unlock()
		if fail {
			r.TB.Error(msg)
		} else {
			r.TB.Log(msg)
		}
		if stop {
			r.TB.FailNow()
		}
		return
	}
	if msg != "" {
		r.msgs = append(r.msgs, msg)
	}
	r.failed = r.failed || fail
	r.mu.Unlock()
	if stop {
		runtime.Goexit()
	}
}

func (r *recorder) Helper() {}

func (r *recorder) Fail()             { r.report(true, false, "") }
func (r *recorder) FailNow()          { r.report(true, true, "") }
func (r *recorder) Error(args ...any) { r.report(true, false, fmt.Sprintln(args...)) }
func (r *recorder) Errorf(format string, args ...any) {
	r.report(true, false, fmt.Sprintf(format, args...))
}
func (r *recorder) Fatal(args ...any) { r.report(true, true, fmt.Sprintln(args...)) }
func (r *recorder) Fatalf(format string, args ...any) {
	r.report(true, true, fmt.Sprintf(format, args...))
}

func (r *recorder) Failed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finished {
		return r.TB.Failed()
	}
	return r.failed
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
	r.msgs = append(r.msgs, msg)
	r.mu.Unlock()
	runtime.Goexit()
}

func (r *recorder) Skipped() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.skipped
}
