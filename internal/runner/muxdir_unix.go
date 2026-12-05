//go:build unix

package runner

import (
	"os"
	"syscall"
)

// ownedByUs reports whether the current user owns the file.
func ownedByUs(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return !ok || int(st.Uid) == geteuid()
}
