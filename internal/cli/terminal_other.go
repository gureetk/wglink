//go:build !(linux || darwin || freebsd || openbsd || netbsd || dragonfly || windows)

package cli

import "os"

// isTerminal reports whether f is a character device other than
// /dev/null, where wglink has no way to ask the terminal driver without a
// module. See terminal_unix.go.
func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(fi, null)
}
