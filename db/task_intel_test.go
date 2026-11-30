package db

import (
	"context"
	"testing"
)

// TestTaskIntelRollup: facts, goals, findings by class and consolidated cases
// are reported together, and false positives stay out of the counts.
func TestTaskIntelRollup(t *testing.T) {
	d := reviewDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("intel", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFinding(task.ID, 0, "idor", "same issue", "high", "s", "", "worker", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFinding(task.ID, 0, "idor", "same issue", "high", "s", "", "worker", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFinding(task.ID, 0, "xss", "other", "high", "s", "", "worker", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFinding(task.ID, 0, "ssrf", "noise", "low", "s", "", "worker", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET status='false_positive' WHERE task_id=$1 AND vulnclass='ssrf'`, task.ID); err != nil {
		t.Fatal(err)
	}
	intel, err := d.BuildTaskIntel(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if intel.QualifyingFindings != 3 {
		t.Fatalf("qualifying findings = %d, want 3", intel.QualifyingFindings)
	}
	if intel.FindingCases != 2 {
		t.Fatalf("cases = %d, want 2 (idor consolidated, xss separate)", intel.FindingCases)
	}
	if intel.FindingsByClass["idor"] != 2 || intel.FindingsByClass["xss"] != 1 {
		t.Fatalf("by class = %+v", intel.FindingsByClass)
	}
	if intel.Status == "" {
		t.Fatal("intel has no status")
	}
	if _, err := d.BuildTaskIntel(ctx, 999999); err == nil {
		t.Fatal("unknown task built intel")
	}
}
