//go:build unix

package account

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// claimLock takes an exclusive, non-blocking flock on the vault's lock file.
// The file is never deleted and the kernel drops the lock when the holding
// process dies, so there is no stale-lock state to reclaim and no
// remove-then-create race: two processes cannot hold the vault lock at once.
func claimLock(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("account: cannot create vault dir: %w", err)
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("account: cannot open vault lock: %w", err)
	}
	// The lock file survives between processes; keep its mode tight no
	// matter who created it first.
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, fmt.Errorf("account: cannot protect vault lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("account: vault is locked by another process")
		}
		return nil, fmt.Errorf("account: cannot lock vault: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
