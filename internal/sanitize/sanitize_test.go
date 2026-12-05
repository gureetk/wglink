package sanitize_test

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/gureetk/wglink/internal/nodetest"
	"github.com/gureetk/wglink/internal/sanitize"
)

func TestTextAndLine(t *testing.T) {
	for _, tc := range []struct {
		in, text, line string
	}{
		{"plain name", "plain name", "plain name"},
		{"Gerät ✓ 日本", "Gerät ✓ 日本", "Gerät ✓ 日本"},
		{"\x1b[2J\x1b[H", `\x1b[2J\x1b[H`, `\x1b[2J\x1b[H`},
		{"\x1b]0;owned\x07", `\x1b]0;owned\x07`, `\x1b]0;owned\x07`},
		{"\u009b2J", `\u009b2J`, `\u009b2J`},
		{"\x9b2J", `\x9b2J`, `\x9b2J`},
		{"a\x7fb", `a\x7fb`, `a\x7fb`},
		{"\rok", `\rok`, `\rok`},
		{"a\x00b", `a\x00b`, `a\x00b`},
		{"abc\u202edef", `abc\u202edef`, `abc\u202edef`},
		{"\U000e0001", `\U000e0001`, `\U000e0001`},
		{"\xff\xfe", `\xff\xfe`, `\xff\xfe`},
		{"\ufffd", "\ufffd", "\ufffd"}, // a real replacement character is fine
		{"two\nlines\tand a tab", "two\nlines\tand a tab", `two\nlines\tand a tab`},
	} {
		if got := sanitize.Text(tc.in); got != tc.text {
			t.Errorf("Text(%q) = %q, want %q", tc.in, got, tc.text)
		}
		if got := sanitize.Line(tc.in); got != tc.line {
			t.Errorf("Line(%q) = %q, want %q", tc.in, got, tc.line)
		}
	}
}

func TestHostileIsInert(t *testing.T) {
	for _, h := range nodetest.Hostile {
		for _, s := range []string{h.Text, "before " + h.Text + " after", strings.Repeat(h.Text, 1000)} {
			text, line := sanitize.Text(s), sanitize.Line(s)
			if what := nodetest.Inert(text, true); what != "" {
				t.Errorf("%s: Text left %q in %q", h.Name, what, text)
			}
			if what := nodetest.Inert(line, false); what != "" {
				t.Errorf("%s: Line left %q in %q", h.Name, what, line)
			}
			if strings.ContainsAny(line, "\n\t") {
				t.Errorf("%s: Line left a newline or tab: %q", h.Name, line)
			}
			if sanitize.Text(text) != text || sanitize.Line(line) != line {
				t.Errorf("%s: cleaning again changed the result", h.Name)
			}
			if len(text) > sanitize.MaxText || len(line) > sanitize.MaxLine {
				t.Errorf("%s: %d and %d bytes, over the limits", h.Name, len(text), len(line))
			}
		}
	}
}

func TestLimits(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    func(string) string
		max  int
	}{{"Text", sanitize.Text, sanitize.MaxText}, {"Line", sanitize.Line, sanitize.MaxLine}} {
		if s := strings.Repeat("a", tc.max); tc.f(s) != s {
			t.Errorf("%s cut %d bytes, its limit", tc.name, tc.max)
		}
		got := tc.f(strings.Repeat("a", tc.max+1))
		if len(got) > tc.max || !strings.HasSuffix(got, " [...]") {
			t.Errorf("%s of %d bytes = %d bytes ending %q", tc.name, tc.max+1, len(got), got[max(0, len(got)-10):])
		}
		// An escape is never cut in two.
		got = tc.f(strings.Repeat("\x1b", tc.max))
		if body := strings.TrimSuffix(got, " [...]"); len(got) > tc.max || len(body)%4 != 0 || strings.ReplaceAll(body, `\x1b`, "") != "" {
			t.Errorf("%s of ESCs = %d bytes: %q", tc.name, len(got), got[max(0, len(got)-12):])
		}
		// Nor is a character of several bytes.
		got = tc.f(strings.Repeat("日", tc.max))
		if !utf8.ValidString(got) || len(got) > tc.max {
			t.Errorf("%s of 日 = %d bytes, valid %v", tc.name, len(got), utf8.ValidString(got))
		}
	}
}

func TestJSON(t *testing.T) {
	type doc struct {
		Name string            `json:"name"`
		Errs map[string]string `json:"errs"`
	}
	for _, h := range nodetest.Hostile {
		in := doc{Name: h.Text, Errs: map[string]string{"pve1": h.Text, h.Text: "x"}}
		b, err := json.MarshalIndent(in, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		got := sanitize.JSON(b)
		if what := nodetest.Inert(string(got), true); what != "" {
			t.Errorf("%s: JSON left %q in %s", h.Name, what, got)
		}
		var before, after doc
		if err := json.Unmarshal(b, &before); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(got, &after); err != nil {
			t.Fatalf("%s: JSON made invalid JSON: %v\n%s", h.Name, err, got)
		}
		if before.Name != after.Name || len(before.Errs) != len(after.Errs) || before.Errs["pve1"] != after.Errs["pve1"] {
			t.Errorf("%s: JSON changed the value: %q, want %q", h.Name, after.Name, before.Name)
		}
	}
	if got := string(sanitize.JSON([]byte("{\"a\": \"\U0001F600 x\"}"))); got != "{\"a\": \"\U0001F600 x\"}" {
		t.Errorf("JSON changed graphic text: %s", got)
	}
	if got := string(sanitize.JSON([]byte("\"\U000e0001\""))); got != `"\udb40\udc01"` {
		t.Errorf("JSON of a tag character = %s", got)
	}
}
