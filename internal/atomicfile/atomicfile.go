// Package atomicfile writes files so readers never see a partial write.
package atomicfile

import (
	"os"
	"path/filepath"
)

// Write writes data to a temp file beside path, syncs it and renames it into
// place. A new file gets perm. An existing file keeps its permissions, so a
// file made private stays private, but never more than perm gives: a mode
// with a permission perm lacks, as with a file somebody made group-writable
// or executable, loses it.
func Write(path string, data []byte, perm os.FileMode) error {
	if fi, err := os.Stat(path); err == nil {
		perm &= fi.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	return Finish(tmp, path)
}

// Finish syncs f, a temp file made beside path with os.CreateTemp, closes it
// and renames it into place. Write does this for data it writes itself; a
// caller that makes the temp file early, to know the directory takes a file
// before it starts, writes the data to f and calls Finish.
func Finish(f *os.File, path string) error {
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
