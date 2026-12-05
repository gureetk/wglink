//go:build !unix

package runner

import "os"

// ownedByUs: this build can't tell who owns a file, and has no shared
// connections to protect.
func ownedByUs(os.FileInfo) bool { return true }
