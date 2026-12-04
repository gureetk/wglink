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
	mu     sync.Mutex
	result string // "pass", "skip", "error" or "fatal"
	msg    string
}

func (o *outcome) Helper() {}

func (o *outcome) set(result, msg string, stop bool) {
	o.mu.Lock()
	o.result, o.msg = result, msg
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

// run calls Run on a stand-in test and reports what happened to it.
func run(t *testing.T, mode string, fn func(t testing.TB)) (result, msg string) {
	t.Setenv(Env, mode)
	o := &outcome{TB: t, result: "pass"}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Run(o, "CF-99", 7, fn)
	}()
	<-done
	return o.result, o.msg
}

func TestRun(t *testing.T) {
	for _, c := range []struct {
		name, mode string
		fn         func(t testing.TB)
		result     string
		msg        []string
		absent     string
	}{
		{"failing check skips", "", func(t testing.TB) { t.Errorf("bad %d", 1) }, "skip", []string{"known failure CF-99 (Stage 7)", "bad 1"}, ""},
		{"fatal check skips", "", func(t testing.TB) { t.Fatal("stop"); t.Error("kept going") }, "skip", []string{"known failure CF-99 (Stage 7)", "stop"}, "kept going"},
		{"panic skips", "", func(t testing.TB) { panic("index out of range") }, "skip", []string{"known failure CF-99 (Stage 7)", "panic: index out of range"}, ""},
		{"passing check fails", "", func(t testing.TB) {}, "fatal", []string{"CF-99 now passes; remove the known-failure marker"}, ""},
		{"skipping check skips", "", func(t testing.TB) { t.Skip("no busybox") }, "skip", []string{"no busybox"}, ""},
		{"fail mode fails", "fail", func(t testing.TB) { t.Errorf("bad") }, "error", []string{"known failure CF-99 (Stage 7)", "bad"}, ""},
		{"fail mode still wants the marker gone", "fail", func(t testing.TB) {}, "fatal", []string{"now passes"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			result, msg := run(t, c.mode, c.fn)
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

func TestRunIfNotKnown(t *testing.T) {
	ran := false
	RunIf(t, false, "CF-99", 7, func(tb testing.TB) {
		ran = true
		if tb != t {
			t.Error("an unmarked check should get the test itself")
		}
	})
	if !ran {
		t.Error("check didn't run")
	}
}
