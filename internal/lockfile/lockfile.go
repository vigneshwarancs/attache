// Package lockfile serializes Attaché processes that share a vault and
// ledger. Without it, two concurrent `attache ask` invocations could both
// read the same ledger head and fork the hash chain.
package lockfile

// Lock is a held lock. Release it exactly once.
type Lock interface {
	Release() error
}

// Acquire takes an exclusive lock on path, creating the file if needed. It
// fails immediately rather than waiting if another process holds the lock.
func Acquire(path string) (Lock, error) { return acquire(path) }
