package knownfail

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// outcome is what Run did to the test that called it.
type outcome struct {
	testing.TB
	mu       sync.Mutex
	results  []string // "skip", "error", "fatal" or "log", in order
	msgs     []string
	cleanups []func()
}

func (o *outcome) Helper() {}

func (o *outcome) set(result, msg string, stop bool) {
	o.mu.Lock()
	o.results = append(o.results, result)
	o.msgs = append(o.msgs, msg)
	o.mu.Unlock()
	if stop {
		runtime.Goexit()
	}
}

func (o *outcome) Skipf(format string, args ...any) {
	o.set("skip", fmt.Sprintf(format, args...), true)
}
func (o *outcome) Errorf(format string, args ...any) {
	o.set("error", fmt.Sprintf(format, args...), false)
}
func (o *outcome) Fatalf(format string, args ...any) {
	o.set("fatal", fmt.Sprintf(format, args...), true)
}
func (o *outcome) Logf(format string, args ...any) {
	o.set("log", fmt.Sprintf(format, args...), false)
}
func (o *outcome) Error(args ...any) { o.set("error", fmt.Sprint(args...), false) }
func (o *outcome) Cleanup(f func()) {
	o.mu.Lock()
	o.cleanups = append(o.cleanups, f)
	o.mu.Unlock()
}

// run calls Run on a stand-in test and reports what happened to it: the
// first of its results that isn't a log ("pass" if none), and every message.
func run(t *testing.T, mode string, want Want, fn func(t testing.TB)) (result, msg string) {
	t.Setenv(Env, mode)
	o := &outcome{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Run(o, "CF-99", 7, want, fn)
	}()
	<-done
	result = "pass"
	for _, r := range o.results {
		if r != "log" {
			result = r
			break
		}
	}
	return result, strings.Join(o.msgs, "\n")
}

func TestRun(t *testing.T) {
	bad := Message("bad")
	for _, c := range []struct {
		name, mode string
		want       Want
		fn         func(t testing.TB)
		result     string
		msg        []string
		absent     string
	}{
		{"matching failure skips", "", bad, func(t testing.TB) { t.Errorf("bad %d", 1) }, "skip", []string{"known failure CF-99 (Stage 7)", "bad 1"}, "doesn't declare"},
		{"matching fatal skips", "", Message("stop"), func(t testing.TB) { t.Fatal("stop"); t.Error("kept going") }, "skip", []string{"known failure CF-99 (Stage 7)", "stop"}, "kept going"},
		{"several matching failures skip", "", Message("bad", "worse"), func(t testing.TB) { t.Error("bad"); t.Error("worse") }, "skip", []string{"bad", "worse"}, ""},
		{"declared panic skips", "", Panic("index out of range"), func(t testing.TB) { panic("index out of range [3]") }, "skip", []string{"known failure CF-99 (Stage 7)", "panic: index out of range"}, ""},
		{"matching failure then declared panic skips", "", Message("accepted").OrPanic("nil pointer"), func(t testing.TB) {
			t.Error("accepted it")
			var p *struct{ x int }
			_ = p.x
		}, "skip", []string{"accepted it", "nil pointer dereference"}, ""},
		{"non-matching failure fails", "", bad, func(t testing.TB) { t.Errorf("fake: stub broke") }, "error", []string{"doesn't declare", `want a message with "bad"`, "fake: stub broke"}, ""},
		{"non-matching fatal fails", "", bad, func(t testing.TB) { t.Fatal("fixture: no such file") }, "error", []string{"doesn't declare", "fixture: no such file"}, ""},
		{"a leak report beside the declared failure fails", "", bad, func(t testing.TB) {
			t.Errorf("a private key leaked into script output:\nbad")
			t.Errorf("bad")
		}, "error", []string{"doesn't declare", "leaked"}, ""},
		{"only the first line counts", "", bad, func(t testing.TB) { t.Errorf("fake: stub broke:\nbad output") }, "error", []string{"doesn't declare"}, ""},
		{"undeclared panic fails", "", bad, func(t testing.TB) { panic("index out of range") }, "error", []string{"doesn't declare", "panic: index out of range"}, ""},
		{"other panic fails", "", Panic("As4 called on IPv6 address"), func(t testing.TB) { panic("index out of range") }, "error", []string{"doesn't declare", "panic: index out of range"}, ""},
		{"message where a panic is declared fails", "", Panic("bad"), func(t testing.TB) { t.Error("bad") }, "error", []string{"doesn't declare"}, ""},
		{"failing with no message fails", "", bad, func(t testing.TB) { t.Fail() }, "error", []string{"doesn't declare", "no message"}, ""},
		{"passing check fails", "", bad, func(t testing.TB) {}, "fatal", []string{"CF-99 now passes; remove the known-failure marker"}, ""},
		{"skipping check skips", "", bad, func(t testing.TB) { t.Skip("no busybox") }, "skip", []string{"no busybox"}, ""},
		{"fail mode fails", "fail", bad, func(t testing.TB) { t.Errorf("bad") }, "error", []string{"known failure CF-99 (Stage 7)", "bad"}, "doesn't declare"},
		{"fail mode fails a non-matching failure too", "fail", bad, func(t testing.TB) { t.Errorf("worse") }, "error", []string{"doesn't declare", "worse"}, ""},
		{"fail mode still wants the marker gone", "fail", bad, func(t testing.TB) {}, "fatal", []string{"now passes"}, ""},
		{"a marker must declare a failure", "", Want{}, func(t testing.TB) { t.Error("anything") }, "fatal", []string{"must declare"}, ""},
		{"a marker can't declare an empty text", "", Message(""), func(t testing.TB) { t.Error("anything") }, "fatal", []string{"must declare"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			result, msg := run(t, c.mode, c.want, c.fn)
			if result != c.result {
				t.Errorf("result = %s (%q), want %s", result, msg, c.result)
			}
			for _, want := range c.msg {
				if !strings.Contains(msg, want) {
					t.Errorf("message %q lacks %q", msg, want)
				}
			}
			if c.absent != "" && strings.Contains(msg, c.absent) {
				t.Errorf("message %q has %q", msg, c.absent)
			}
		})
	}
}

// TestCleanupReportsReachTheTest: a leak check that runs as a cleanup, once
// the marked check has returned, fails the real test.
func TestCleanupReportsReachTheTest(t *testing.T) {
	t.Setenv(Env, "")
	o := &outcome{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Run(o, "CF-99", 7, Message("bad"), func(t testing.TB) {
			t.Cleanup(func() { t.Errorf("a private key leaked into the output of run1") })
			t.Error("bad")
		})
	}()
	<-done
	if len(o.cleanups) != 1 {
		t.Fatalf("%d cleanups registered, want 1", len(o.cleanups))
	}
	o.cleanups[0]()
	if got := strings.Join(o.results, " "); got != "skip error" {
		t.Errorf("results %q, want the skip and then the cleanup's error: %q", got, o.msgs)
	}
	if len(o.msgs) < 2 || !strings.Contains(o.msgs[1], "leaked") {
		t.Errorf("the cleanup's report didn't reach the test: %q", o.msgs)
	}
}

func TestRunIfNotKnown(t *testing.T) {
	ran := false
	RunIf(t, false, "CF-99", 7, Message("bad"), func(tb testing.TB) {
		ran = true
		if tb != t {
			t.Error("an unmarked check should get the test itself")
		}
	})
	if !ran {
		t.Error("check didn't run")
	}
}
