package db

import (
	"context"
	"testing"
)

// TestFindingCasesConsolidateSameIssue: findings with the same class and title
// land in one case (primary + duplicates), while a different title stays its own.
func TestFindingCasesConsolidateSameIssue(t *testing.T) {
	d := reviewDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("cases", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	first, err := d.AddFinding(task.ID, 0, "idor", "Read another user's invoice", "high", "s1", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.AddFinding(task.ID, 0, "IDOR", "  read another user's   invoice ", "high", "s2", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	cases, err := d.ListFindingCases(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 1 {
		t.Fatalf("cases = %+v, want one consolidated case", cases)
	}
	if len(cases[0].Members) != 2 {
		t.Fatalf("members = %+v, want both findings", cases[0].Members)
	}
	if cases[0].Members[0].FindingID != first || cases[0].Members[0].Role != "primary" {
		t.Fatalf("primary = %+v, want finding %d", cases[0].Members[0], first)
	}
	if cases[0].Members[1].FindingID != second || cases[0].Members[1].Role != "duplicate" {
		t.Fatalf("duplicate = %+v, want finding %d", cases[0].Members[1], second)
	}

	other, err := d.AddFinding(task.ID, 0, "idor", "Different endpoint exposes invoices", "high", "s3", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	cases, err = d.ListFindingCases(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 2 || cases[1].Members[0].FindingID != other {
		t.Fatalf("cases after a different title = %+v", cases)
	}
	// A finding detached from its task (task deleted) has no case to join.
	if _, _, err := d.LinkFindingCase(ctx, 999999); err != nil {
		t.Fatalf("unknown finding = %v", err)
	}
}
