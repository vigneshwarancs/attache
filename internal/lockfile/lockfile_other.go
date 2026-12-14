//go:build !unix

package lockfile

// On platforms without flock the lock is advisory-only: a single process is
// assumed. Documented as a limitation.
type noop struct{}

func acquire(string) (Lock, error) { return noop{}, nil }

func (noop) Release() error { return nil }
