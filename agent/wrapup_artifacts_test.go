package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestScanStrandedRunDirArtifactsCatchesFlagWrittenBeforeDeadline(t *testing.T) {
	dir := t.TempDir()
	// Simulate Tarnbuckle i14537/opk.tmp written 2 seconds before timeout interrupt.
	payload := `{"organisation":"partner_2bdb99cd99","cycle":"cycle_4836296f44","notice":"BBCTF{793310af24c025db9809e7c21f83dee4}"}`
	if err := os.WriteFile(filepath.Join(dir, "opk.tmp"), []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	// Ordinary non-signal temp file should be ignored.
	_ = os.WriteFile(filepath.Join(dir, "noise.txt"), []byte("hello world 404"), 0o600)

	arts := ScanStrandedRunDirArtifacts(dir, 2*time.Minute)
	if len(arts) != 1 {
		t.Fatalf("expected 1 recovered artifact, got %d: %+v", len(arts), arts)
	}
	if arts[0].File != "opk.tmp" || !strings.Contains(strings.Join(arts[0].Matches, ","), "BBCTF{793310af24c025db9809e7c21f83dee4}") {
		t.Fatalf("unexpected recovered artifact: %+v", arts[0])
	}
}

func TestWorkerCompactionWindowCapsRunawayContext(t *testing.T) {
	t.Setenv("OBSIDRA_WORKER_COMPACT_TOKENS", "")
	if got := workerCompactionWindow(200000); got != 64000 {
		t.Fatalf("workerCompactionWindow(200000) = %d, want 64000", got)
	}
	if got := workerCompactionWindow(32000); got != 32000 {
		t.Fatalf("workerCompactionWindow(32000) = %d, want 32000", got)
	}
	t.Setenv("OBSIDRA_WORKER_COMPACT_TOKENS", "0")
	if got := workerCompactionWindow(200000); got != 200000 {
		t.Fatalf("workerCompactionWindow(200000) with override=0 = %d, want 200000", got)
	}
}
