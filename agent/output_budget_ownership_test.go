//go:build !windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestSpillOversizedOutputInheritsParentSandboxUID(t *testing.T) {
	taskDir := t.TempDir()
	if os.Geteuid() == 0 {
		if err := os.Chown(taskDir, 20002, 20002); err != nil {
			t.Fatal(err)
		}
	}
	spillDir := filepath.Join(taskDir, ".tool-spill")
	big := strings.Repeat("x", 16000)
	summary := SpillOversizedOutput(big, spillDir, "canonical_surface_matrix", "deadbeef", 4096)
	if !strings.Contains(summary, "canonical_surface_matrix-deadbeef.txt") {
		t.Fatalf("expected spill path in summary, got %q", summary)
	}
	fullPath := filepath.Join(spillDir, "canonical_surface_matrix-deadbeef.txt")
	if _, err := os.Stat(fullPath); err != nil {
		t.Fatalf("spill file missing: %v", err)
	}
	if os.Geteuid() == 0 {
		for _, p := range []string{spillDir, fullPath} {
			info, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok || st.Uid != 20002 || st.Gid != 20002 {
				t.Fatalf("%s owner = %d:%d, want 20002:20002", p, st.Uid, st.Gid)
			}
		}
	}
}

func TestClipCoverageRunesCapsAt500WithoutError(t *testing.T) {
	long := strings.Repeat("a", 650)
	got := clipCoverageRunes(long, 500)
	if len([]rune(got)) > 500 || !strings.HasSuffix(got, "...") {
		t.Fatalf("clipCoverageRunes len=%d suffix=%q", len([]rune(got)), got[len(got)-5:])
	}
}
