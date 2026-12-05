//go:build !unix

package state

// canLock: this build has no flock, so Lock locks nothing and warns.
var canLock = false

func lock(string) (func(), error) { return func() {}, nil }
