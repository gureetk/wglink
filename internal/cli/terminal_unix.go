//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package cli

import (
	"os"
	"syscall"
	"unsafe"
)

// isTerminal reports whether f is a terminal: whether the terminal driver
// gives its settings. A character device isn't enough: /dev/null is one,
// and a command run from cron or CI with its input from there would ask,
// read the end of the file and take it as "no" where it should stop and
// name --yes. This is the ioctl that golang.org/x/term makes, written
// here so that the default build needs no module for it (CF-33).
func isTerminal(f *os.File) bool {
	conn, err := f.SyscallConn()
	if err != nil {
		return false
	}
	var t syscall.Termios
	errno := syscall.Errno(0)
	err = conn.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, fd, ioctlGetTermios, uintptr(unsafe.Pointer(&t)))
	})
	return err == nil && errno == 0
}
