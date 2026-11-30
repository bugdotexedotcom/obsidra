package db

import (
	"context"
	"fmt"
	"testing"
)

// TestRecordFindingTxLinksCases: the worker's report_finding path (RecordFinding ->
// RecordFindingTx) must consolidate exact repeats into a case. Before the fix this
// path inserted findings without ever calling the case linker, so finding_cases
// stayed empty and the UI showed every duplicate as a separate report.
func TestRecordFindingTxLinksCases(t *testing.T) {
	d := reviewDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("tx-cases", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var expID int64
	if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, task.ID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	st := d.Exploration(expID)
	for _, name := range []string{"Read another user's invoice", "  read another user's   INVOICE "} {
		if _, err := st.RecordFinding(ctx, RecordFindingInput{
			ExplorationID: expID, TaskID: task.ID, VulnClass: "idor", Name: name,
			Severity: "high", Summary: "confirmed", Evidence: "proof", Worker: "test",
		}); err != nil {
			t.Fatal(err)
		}
	}
	cases, err := d.ListFindingCases(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 1 || len(cases[0].Members) != 2 {
		t.Fatalf("cases = %+v, want one case with both findings", cases)
	}
	if cases[0].Members[0].Role != "primary" || cases[0].Members[1].Role != "duplicate" {
		t.Fatalf("member roles = %+v", cases[0].Members)
	}
}

// TestTriageDuplicatePersists: a duplicate verdict stores the canonical id and puts
// the finding in the canonical's case. It used to survive only as prose in
// acceptance_reason, so the UI could not group or hide it.
func TestTriageDuplicatePersists(t *testing.T) {
	d := reviewDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("dup-cases", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := d.AddFinding(task.ID, 0, "idor", "Bank-wide statement IDOR", "high", "s", "ev", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	dup, err := d.AddFinding(task.ID, 0, "idor", "Legacy transactions cross-account read", "high", "s", "ev", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	// The duplicate carries the stronger material: its report/description must be
	// merged into the canonical row, and the weak duplicate must not stay primary.
	if _, err := d.Exec(`UPDATE findings SET description='dup root cause', report='dup report body', verification_status='verified', poe_level=4 WHERE id=$1`, dup); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingTriageWithDuplicate(dup, FindingDuplicate, "same root cause as canonical", canonical); err != nil {
		t.Fatalf("triage duplicate: %v", err)
	}
	var linked *int64
	if err := d.QueryRow(`SELECT duplicate_of FROM findings WHERE id=$1`, dup).Scan(&linked); err != nil {
		t.Fatal(err)
	}
	if linked == nil || *linked != canonical {
		t.Fatalf("duplicate_of = %v, want %d", linked, canonical)
	}
	var gotDesc, gotReport, gotVerification string
	var gotPoE int
	if err := d.QueryRow(`SELECT COALESCE(description,''), COALESCE(report,''), COALESCE(verification_status,''), COALESCE(poe_level,0) FROM findings WHERE id=$1`, canonical).
		Scan(&gotDesc, &gotReport, &gotVerification, &gotPoE); err != nil {
		t.Fatal(err)
	}
	if gotDesc != "dup root cause" || gotReport != "dup report body" {
		t.Fatalf("canonical did not inherit duplicate material: desc=%q report=%q", gotDesc, gotReport)
	}
	if gotVerification != "verified" || gotPoE != 4 {
		t.Fatalf("canonical verification not raised: %q poe=%d", gotVerification, gotPoE)
	}
	var newValue string
	if err := d.QueryRow(`SELECT new_value FROM findings_events WHERE finding_id=$1 AND field='duplicate_of' ORDER BY id DESC LIMIT 1`, dup).Scan(&newValue); err != nil {
		t.Fatal(err)
	}
	if newValue == "" {
		t.Fatal("triage event did not record the canonical id")
	}
	cases, err := d.ListFindingCases(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 1 || len(cases[0].Members) != 2 {
		t.Fatalf("cases = %+v, want one consolidated case", cases)
	}
	if cases[0].Members[0].FindingID != canonical || cases[0].Members[0].Role != "primary" {
		t.Fatalf("primary = %+v, want %d", cases[0].Members[0], canonical)
	}
	if cases[0].Members[1].FindingID != dup || cases[0].Members[1].Role != "duplicate" {
		t.Fatalf("duplicate = %+v, want %d", cases[0].Members[1], dup)
	}
}

// TestBackfillFindingCases: findings written before duplicate_of existed carry the
// canonical id only as triage prose; the backfill recovers the link and the case.
func TestBackfillFindingCases(t *testing.T) {
	d := reviewDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("backfill-cases", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := d.AddFinding(task.ID, 0, "sqli", "SQLi in search", "high", "s", "ev", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	dup, err := d.AddFinding(task.ID, 0, "sqli", "Blind SQLi elsewhere", "high", "s", "ev", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Legacy shape: status + prose only, no duplicate_of and no case.
	if _, err := d.Exec(`UPDATE findings SET status='duplicate', acceptance_reason=$1 WHERE id=$2`,
		"same root cause; canonical reference is existing finding "+fmt.Sprintf("%d", canonical)+".", dup); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET status='duplicate' WHERE id=$1`, dup); err != nil {
		t.Fatal(err)
	}
	n, err := d.BackfillFindingCases(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("backfilled %d findings, want 1", n)
	}
	var linked *int64
	if err := d.QueryRow(`SELECT duplicate_of FROM findings WHERE id=$1`, dup).Scan(&linked); err != nil {
		t.Fatal(err)
	}
	if linked == nil || *linked != canonical {
		t.Fatalf("duplicate_of = %v, want %d", linked, canonical)
	}
	cases, err := d.ListFindingCases(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 1 || len(cases[0].Members) != 2 {
		t.Fatalf("cases after backfill = %+v", cases)
	}
}

// TestBackfillEndpointFallback: a legacy duplicate whose triage prose never named the
// canonical finding is still linked when exactly one same-class finding covers the
// same endpoint. Ambiguous matches (two candidates) are left unlinked rather than
// guessed.
func TestBackfillEndpointFallback(t *testing.T) {
	d := reviewDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("endpoint-fallback", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := d.AddFinding(task.ID, 0, "sqli", "SQL injection in POST /forgot-password", "high", "s", "ev", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET status='confirmed' WHERE id=$1`, canonical); err != nil {
		t.Fatal(err)
	}
	dup, err := d.AddFinding(task.ID, 0, "sqli", "Blind SQL injection at /forgot-password", "high", "s", "ev", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET status='duplicate', acceptance_reason='same root cause, proven again' WHERE id=$1`, dup); err != nil {
		t.Fatal(err)
	}
	if _, err := d.BackfillFindingCases(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	var linked *int64
	if err := d.QueryRow(`SELECT duplicate_of FROM findings WHERE id=$1`, dup).Scan(&linked); err != nil {
		t.Fatal(err)
	}
	if linked == nil || *linked != canonical {
		t.Fatalf("endpoint fallback: duplicate_of = %v, want %d", linked, canonical)
	}

	// Ambiguity: a second confirmed finding on the same endpoint means no inference.
	task2, err := d.CreateTaskWithOptions("endpoint-ambiguous", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		id, err := d.AddFinding(task2.ID, 0, "sqli", "SQL injection in GET /search", "high", "s", "ev", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE findings SET status='confirmed' WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
	}
	dup2, err := d.AddFinding(task2.ID, 0, "sqli", "Blind SQL injection in GET /search", "high", "s", "ev", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET status='duplicate', acceptance_reason='same root cause' WHERE id=$1`, dup2); err != nil {
		t.Fatal(err)
	}
	if _, err := d.BackfillFindingCases(ctx, task2.ID); err != nil {
		t.Fatal(err)
	}
	var ambiguous *int64
	if err := d.QueryRow(`SELECT duplicate_of FROM findings WHERE id=$1`, dup2).Scan(&ambiguous); err != nil {
		t.Fatal(err)
	}
	if ambiguous != nil {
		t.Fatalf("ambiguous endpoint match was linked to %d; must stay unlinked", *ambiguous)
	}
}

// TestFindingMetaCanonicalNameFallsBack: an empty canonical title must fall back to the
// canonical vulnclass in duplicate_of_name, never render blank.
func TestFindingMetaCanonicalNameFallsBack(t *testing.T) {
	d := reviewDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("meta-canonical", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var expID int64
	if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, task.ID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	st := d.Exploration(expID)
	canonical, err := st.RecordFinding(ctx, RecordFindingInput{
		ExplorationID: expID, TaskID: task.ID, VulnClass: "idor", Name: "", Severity: "high",
		Summary: "canonical without a title", Evidence: "ev", Worker: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	dup, err := st.RecordFinding(ctx, RecordFindingInput{
		ExplorationID: expID, TaskID: task.ID, VulnClass: "idor", Name: "duplicate report",
		Severity: "high", Summary: "same bug", Evidence: "ev", Worker: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET duplicate_of=$1, status='duplicate' WHERE id=$2`, canonical.FindingID, dup.FindingID); err != nil {
		t.Fatal(err)
	}
	meta, err := d.FindingMetaByNodeID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	m, ok := meta[dup.NodeID]
	if !ok {
		t.Fatalf("meta missing duplicate node %d", dup.NodeID)
	}
	if m.DuplicateOf != canonical.FindingID || m.DuplicateName != "idor" {
		t.Fatalf("canonical fallback = %+v, want name idor", m)
	}
}
