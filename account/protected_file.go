package account

import (
	"fmt"
	"os"
	"runtime"
)

// readProtectedFile applies the same boundary to existing secret files whether
// the caller is listing, reading configuration, leasing, or preparing a
// mutation. Lstat prevents symlink traversal during the initial validation.
func readProtectedFile(path, kind string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("account: protected %s must be a regular file", kind)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("account: protected %s has unsafe permissions %04o; require no group or other access", kind, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("account: protected %s cannot be read: %w", kind, err)
	}
	return raw, nil
}
