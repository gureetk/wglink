package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// TestInventoryNoticeOnce: a command that looked twice would say so twice.
func TestInventoryNoticeOnce(t *testing.T) {
	cf26Dirs(t)
	var stderr bytes.Buffer
	a := &app{root: &cobra.Command{}}
	a.root.SetErr(&stderr)
	for range 3 {
		if _, err := a.find(); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(stderr.String(), "wglink: using "); n != 1 {
		t.Errorf("the notice came %d times:\n%s", n, stderr.String())
	}
}
