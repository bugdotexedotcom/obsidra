//go:build !unix

package account

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// claimLock is the portable fallback for platforms without flock: an O_EXCL
// lock file carrying the owner pid. The only lock ever reclaimed is one left
// by a crashed operation of THIS process — the in-process per-path mutex
// already serializes this process, and two live processes never share a pid,
// so the remove-then-create sequence cannot produce two concurrent holders.
// A foreign lock is never auto-reclaimed because these platforms cannot prove
// another process is dead; failing closed (manual cleanup after a crash)
// beats stealing a live process's lock.
func claimLock(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("account: cannot create vault dir: %w", err)
	}
	lockPath := path + ".lock"
	for attempt := 0; attempt < 3; attempt++ {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		switch {
		case err == nil:
			if _, werr := fmt.Fprintf(f, "%d\n", os.Getpid()); werr != nil {
				f.Close()
				os.Remove(lockPath)
				return nil, fmt.Errorf("account: cannot write vault lock: %w", werr)
			}
			if cerr := f.Close(); cerr != nil {
				os.Remove(lockPath)
				return nil, fmt.Errorf("account: cannot write vault lock: %w", cerr)
			}
			return func() { _ = os.Remove(lockPath) }, nil
		case errors.Is(err, os.ErrExist):
			data, rerr := os.ReadFile(lockPath)
			if rerr == nil {
				if pid, perr := strconv.Atoi(strings.TrimSpace(string(data))); perr == nil {
					if pid == os.Getpid() {
						_ = os.Remove(lockPath)
						continue
					}
					return nil, fmt.Errorf("account: vault is locked by process %d", pid)
				}
			}
			// A lock file without a readable pid may be actively written by
			// another process; refuse rather than race it.
			return nil, fmt.Errorf("account: vault lock file is unreadable, refusing to touch it: %s", lockPath)
		default:
			return nil, fmt.Errorf("account: cannot lock vault: %w", err)
		}
	}
	return nil, fmt.Errorf("account: vault lock contention")
}
