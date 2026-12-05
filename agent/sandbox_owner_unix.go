//go:build !windows

package agent

import (
	"os"
	"syscall"
)

// ownershipDiffers reports whether path already carries the target uid/gid and
// permission bits. The startup hardening pass walks every task and session file;
// chown is a heavy metadata write, so it must only run when the value actually
// changed. Reading the same metadata costs a stat that is already in cache.
func ownershipDiffers(fi os.FileInfo, uid, gid int, mode os.FileMode) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	return int(st.Uid) != uid || int(st.Gid) != gid || fi.Mode().Perm() != mode.Perm()
}
