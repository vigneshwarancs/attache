//go:build unix

package lockfile

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

type flock struct{ f *os.File }

func acquire(path string) (Lock, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("lock: another attache process is using %s", path)
		}
		return nil, fmt.Errorf("lock: %w", err)
	}
	return &flock{f: f}, nil
}

func (l *flock) Release() error {
	// Closing the descriptor drops the flock.
	return l.f.Close()
}
