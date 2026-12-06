//go:build integration

package integration

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gureetk/wglink/internal/engine"
)

// Tests for CF-30 with the real binary and real nodes: how long a status
// check waits for a node that doesn't answer. cf30_ui_test.go has ctrl+c
// in the dashboard during an apply.

// TestStatusGivesUpOnAHangingNode: "wglink status" gives a node that
// doesn't answer engine.StatusTimeout (30 seconds), as the dashboard does,
// not the two minutes of plan and apply. alpha, the first end of the link,
// hangs; bravo answers both rounds, so the check takes one timeout.
func TestStatusGivesUpOnAHangingNode(t *testing.T) {
	l := newLab(t)
	l.addExecNode("alpha", 1)
	l.addExecNode("bravo", 2)
	l.wglink("connect", "alpha", "bravo", "--name", "lab")
	l.wglink("apply", "--yes")
	l.consistent(t, "lab", []string{"alpha", "bravo"})

	wrapper := l.nodes["alpha"].run[0]
	orig, err := os.ReadFile(wrapper)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wrapper, []byte("#!/bin/sh\nexec sleep 300\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	out, err := l.tryWglink("status", "--net", "lab")
	took := time.Since(start)
	// Put alpha back, so that the lab's cleanup can read its files.
	if err := os.WriteFile(wrapper, orig, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Logf("status took %v (%v)", took.Round(100*time.Millisecond), err)
	if took < engine.StatusTimeout-time.Second || took > engine.StatusTimeout+20*time.Second {
		t.Errorf("status took %v with alpha hanging; want one status timeout, %v", took.Round(100*time.Millisecond), engine.StatusTimeout)
	}
	for _, want := range []string{"alpha  10.99.0.1       unreachable", "bravo  10.99.0.2       up", "context deadline exceeded"} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %q:\n%s", want, out)
		}
	}
}
