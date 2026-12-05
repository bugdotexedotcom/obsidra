//go:build !windows

package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// TestOwnershipDiffersOnlyWhenValuesChange pins the startup fast path: the
// hardening walk must skip chown/chmod for files that already carry the target
// uid/gid/mode, and must catch every kind of drift.
func TestOwnershipDiffersOnlyWhenValuesChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Getuid(), os.Getgid()
	if ownershipDiffers(fi, uid, gid, 0o600) {
		t.Fatal("a file already at its target ownership must not be rewritten")
	}
	if !ownershipDiffers(fi, uid, gid, 0o640) {
		t.Fatal("a mode change must be detected")
	}
	if !ownershipDiffers(fi, uid+1, gid, 0o600) {
		t.Fatal("a uid change must be detected")
	}
	if !ownershipDiffers(fi, uid, gid+1, 0o600) {
		t.Fatal("a gid change must be detected")
	}
}
