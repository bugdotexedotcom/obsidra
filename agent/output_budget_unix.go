//go:build !windows

package agent

import (
	"os"
	"path/filepath"
	"syscall"
)

// inheritParentSandboxOwner hands spillDir and fullPath to the non-root sandbox
// uid/gid owning filepath.Dir(spillDir) when the backend runs as root. Without
// this, `.tool-spill/*.txt` is created 0600 root:root and sandboxed Bash
// commands (uid=20000+taskID) get EACCES reading their own spilled tool output.
func inheritParentSandboxOwner(spillDir, fullPath string) {
	if os.Geteuid() != 0 {
		return
	}
	parent := filepath.Dir(filepath.Clean(spillDir))
	info, err := os.Stat(parent)
	if err != nil {
		return
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return
	}
	uid, gid := int(st.Uid), int(st.Gid)
	_ = os.Chown(spillDir, uid, gid)
	_ = os.Chown(fullPath, uid, gid)
}
