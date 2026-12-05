// Package sanitize makes text that came from a node, or from the state
// file, safe to show in a terminal or the dashboard.
//
// A node, or whoever can edit the state file, chooses the bytes of a host
// name, an error message, an interface or guest name. Printed as they are,
// escape sequences in them could move the cursor and rewrite lines already
// on the screen, such as a plan above the "Apply these changes?" prompt,
// hide text, or set the window title. Text and Line replace every
// character a terminal could act on with a visible escape, such as \x1b,
// and cap the length, so that what is shown is inert and bounded.
//
// The node package passes each string it reads from a node's output
// through Line. Runner errors pass through Text when they are formatted,
// and the commands and the dashboard pass errors, and names that can come
// from the state file, through Text or Line where they show them.
package sanitize

import (
	"fmt"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// The most Text and Line return, in bytes. A message from a node is a few
// lines, such as a wg-quick trace or 15 lines of a unit's journal; a name
// is a few dozen characters.
const (
	MaxText = 16 << 10
	MaxLine = 256
)

// cutMark ends text that was cut short.
const cutMark = " [...]"

// Text returns s with every character a terminal could act on replaced by
// a visible escape: control characters, which take in ESC, DEL and C1
// controls such as CSI (U+009B); other characters that aren't graphic,
// such as bidirectional overrides and zero-width characters; and bytes
// that aren't UTF-8, such as a lone 0x9b, which some terminals read as
// CSI. Newlines and tabs stay, so a message of several lines stays
// readable. The result is at most MaxText bytes.
func Text(s string) string { return clean(s, true, MaxText) }

// Line is Text for a value shown on one line, such as a name: newlines
// and tabs are replaced too, so the value can't start a line of its own or
// shift a table's columns. The result is at most MaxLine bytes.
func Line(s string) string { return clean(s, false, MaxLine) }

// clean does Text's and Line's work. What it returns holds only graphic
// characters, and newlines and tabs if multiline is set, so cleaning it
// again changes nothing.
func clean(s string, multiline bool, limit int) string {
	// An escape is always longer than what it replaces, so the output is
	// as long as s only if nothing needs escaping.
	n := 0
	for i := 0; i < len(s); {
		p, size := piece(s[i:], multiline)
		n += len(p)
		i += size
	}
	if n == len(s) && n <= limit {
		return s
	}
	budget := limit
	if n > limit {
		budget -= len(cutMark)
	}
	b := make([]byte, 0, min(n, limit))
	for i := 0; i < len(s); {
		p, size := piece(s[i:], multiline)
		if len(b)+len(p) > budget {
			break
		}
		b = append(b, p...)
		i += size
	}
	if n > limit {
		b = append(b, cutMark...)
	}
	return string(b)
}

// piece returns how the first character of s is shown, and its length.
func piece(s string, multiline bool) (string, int) {
	r, size := utf8.DecodeRuneInString(s)
	switch {
	case r == utf8.RuneError && size == 1:
		return fmt.Sprintf(`\x%02x`, s[0]), 1
	case r == '\n' || r == '\t':
		if multiline {
			return s[:size], size
		}
		return map[rune]string{'\n': `\n`, '\t': `\t`}[r], size
	case r == '\r':
		return `\r`, size
	case unicode.IsGraphic(r):
		return s[:size], size
	case r < utf8.RuneSelf:
		return fmt.Sprintf(`\x%02x`, r), size
	case r <= 0xffff:
		return fmt.Sprintf(`\u%04x`, r), size
	}
	return fmt.Sprintf(`\U%08x`, r), size
}

// JSON escapes, in JSON that encoding/json wrote, every character that
// Text would escape, as \uXXXX. encoding/json escapes the C0 controls
// itself but writes DEL, C1 controls and the like as they are. Outside
// strings, encoded JSON holds only graphic characters and the whitespace
// left alone here, so the result is the same JSON value.
func JSON(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			out = append(out, `\ufffd`...)
		case r == '\n' || r == '\t' || r == '\r' || r == ' ' || unicode.IsGraphic(r):
			out = append(out, b[i:i+size]...)
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			out = fmt.Appendf(out, `\u%04x\u%04x`, hi, lo)
		default:
			out = fmt.Appendf(out, `\u%04x`, r)
		}
		i += size
	}
	return out
}
