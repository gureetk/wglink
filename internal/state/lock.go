package state

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
)

// LockName is the lock file kept beside wglink.yaml and the state file.
const LockName = "." + FileName + ".lock"

// Warn is where Lock says, once, that this build has no file locks.
var Warn io.Writer = os.Stderr

var warned sync.Once

// Lock takes the one lock of the inventory in dir, which every wglink
// command holds while it changes wglink.yaml, the state file, or the nodes
// on their behalf, so that two commands can't work on one inventory at the
// same time and save over each other. It doesn't wait: if another wglink
// holds the lock, it fails and says so. Call the returned func to release
// it. The lock goes with the process, so a wglink that is killed leaves
// nothing locked.
//
// A build for a system without flock locks nothing, and says so on Warn
// the first time, naming dir.
func Lock(dir string) (unlock func(), err error) {
	if !canLock {
		warned.Do(func() {
			fmt.Fprintf(Warn, "wglink: warning: this build can't lock files (%s has no flock), so nothing keeps two wglink commands from changing %s at the same time; run one at a time\n", runtime.GOOS, dir)
		})
		return func() {}, nil
	}
	release, err := lock(dir)
	if err != nil {
		return nil, err
	}
	// Releasing twice is harmless, so a caller can release early and
	// still defer it.
	var once sync.Once
	return func() { once.Do(release) }, nil
}
