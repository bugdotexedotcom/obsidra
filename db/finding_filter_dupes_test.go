package db

import (
	"fmt"
	"testing"
)

// TestFindingFilterExcludesDuplicates: the reported-findings view hides triage
// duplicates unless the operator explicitly filters for the duplicate status.
func TestFindingFilterExcludesDuplicates(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("filter-dupes", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFinding(task.ID, 0, "idor", "Canonical read BOLA", "high", "s", "ev", "worker", nil); err != nil {
		t.Fatal(err)
	}
	dup, err := d.AddFinding(task.ID, 0, "idor", "Duplicate read BOLA", "high", "s", "ev", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET status='duplicate' WHERE id=$1`, dup); err != nil {
		t.Fatal(err)
	}
	items, total, err := d.ListFindingsPage(FindingFilter{TaskID: itoa64(task.ID), ExcludeDuplicates: true}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(items) != 1 || items[0].ID == dup {
		t.Fatalf("exclude-duplicates page = %d rows total=%d", len(items), total)
	}
	items, _, err = d.ListFindingsPage(FindingFilter{TaskID: itoa64(task.ID), Status: FindingDuplicate, ExcludeDuplicates: true}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].ID != dup {
		t.Fatalf("explicit duplicate filter lost the duplicate: %+v", items)
	}
}

func itoa64(v int64) string { return fmt.Sprintf("%d", v) }
