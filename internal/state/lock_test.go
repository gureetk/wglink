package state

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestLockOneHolder(t *testing.T) {
	dir := t.TempDir()
	unlock, err := Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, LockName)); err != nil {
		t.Errorf("no lock file %s: %v", LockName, err)
	}
	// A second taker doesn't wait; it is told who is in the way and where.
	if _, err := Lock(dir); err == nil || !strings.Contains(err.Error(), "another wglink is changing "+dir) {
		t.Errorf("second Lock: %v", err)
	}
	// Another directory has its own lock.
	other, err := Lock(t.TempDir())
	if err != nil {
		t.Errorf("Lock on another directory: %v", err)
	} else {
		other()
	}
	unlock()
	unlock() // harmless, so a caller can release early and still defer it
	again, err := Lock(dir)
	if err != nil {
		t.Fatalf("Lock after unlock: %v", err)
	}
	again()
	if _, err := Lock(filepath.Join(dir, "missing")); err == nil {
		t.Error("Lock in a directory that doesn't exist worked")
	}
}

// Only one of many takers at a time holds the lock.
func TestLockExcludes(t *testing.T) {
	dir := t.TempDir()
	var wg sync.WaitGroup
	var mu sync.Mutex
	holders, most, got := 0, 0, 0
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				unlock, err := Lock(dir)
				if err != nil {
					continue
				}
				mu.Lock()
				holders++
				got++
				most = max(most, holders)
				mu.Unlock()
				mu.Lock()
				holders--
				mu.Unlock()
				unlock()
			}
		}()
	}
	wg.Wait()
	if most != 1 || got == 0 {
		t.Errorf("at most %d held the lock at once, %d got it; want 1 at a time", most, got)
	}
}

// A build for a system without flock locks nothing. It says so, once.
func TestLockWithoutFlock(t *testing.T) {
	var out bytes.Buffer
	can, warn := canLock, Warn
	defer func() { canLock, Warn, warned = can, warn, sync.Once{} }()
	canLock, Warn, warned = false, &out, sync.Once{}
	dir := t.TempDir()
	one, err := Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	two, err := Lock(dir)
	if err != nil {
		t.Fatalf("a build without locks refused a second Lock: %v", err)
	}
	one()
	two()
	msg := out.String()
	if strings.Count(msg, "\n") != 1 || !strings.Contains(msg, "warning: this build can't lock files") || !strings.Contains(msg, dir) || !strings.Contains(msg, "run one at a time") {
		t.Errorf("warning = %q, want one line that names %s", msg, dir)
	}
	if _, err := os.Stat(filepath.Join(dir, LockName)); err == nil {
		t.Error("a build without locks made a lock file")
	}
}

func TestReadAndWrite(t *testing.T) {
	dir := t.TempDir()
	st, data, err := Read(dir)
	if err != nil || data != nil || len(st.Networks) != 0 {
		t.Fatalf("Read without a file = %+v, %q, %v", st, data, err)
	}
	st.Net("lab").Port = 51820
	wrote, err := st.Write(dir)
	if err != nil {
		t.Fatal(err)
	}
	onDisk, _ := os.ReadFile(filepath.Join(dir, FileName))
	if !bytes.Equal(wrote, onDisk) {
		t.Errorf("Write returned\n%s\nbut the file holds\n%s", wrote, onDisk)
	}
	st, data, err = Read(dir)
	if err != nil || !bytes.Equal(data, onDisk) || st.Networks["lab"].Port != 51820 {
		t.Errorf("Read = %+v, %q, %v", st, data, err)
	}
}
