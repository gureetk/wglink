package engine

import (
	"slices"
	"strings"
	"testing"
)

// CF-29: the endpoint problems came in the order of a map, so one plan
// listed them differently from the next.
func TestEndpointProblemsInNameOrder(t *testing.T) {
	names := []string{"n1", "n2", "n3", "n4", "n5", "n6"}
	l := newLab(t, names...)
	yaml := "version: 1\nnodes:\n"
	for _, n := range names {
		yaml += "  " + n + ": {ssh: root@" + n + "}\n"
	}
	yaml += "networks:\n  lab: {members: [" + strings.Join(names, ", ") + "]}\n"
	var want []string
	for _, n := range names {
		want = append(want, n+`: endpoint: node `+n+`: set endpoint (or "none")`)
	}
	for range 10 {
		_, p := l.plan(yaml, Options{})
		got := slices.DeleteFunc(slices.Clone(p.Problems), func(s string) bool { return !strings.Contains(s, ": endpoint: ") })
		if !slices.Equal(got, want) {
			t.Fatalf("problems:\n%s", strings.Join(p.Problems, "\n"))
		}
	}
}
