package db

import "testing"

// TestFindingClassIsCanonicalAndCandidatesSpanSpellings: findings used to store free-text
// classes ("Information Disclosure" vs "information-disclosure"), so exact-string dedupe
// candidate queries never showed cross-vocabulary duplicates. The writer now stores the
// canonical class and the candidate query matches every alias spelling that resolves to it.
func TestFindingClassIsCanonicalAndCandidatesSpanSpellings(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("class dedupe", "canonical class")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM findings WHERE node_id IN (SELECT id FROM exploration_nodes WHERE exploration_id=$1)`, expID)
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	rec, err := d.Exploration(expID).RecordFinding(t.Context(), RecordFindingInput{
		ExplorationID: expID, VulnClass: "Information Disclosure", Name: "Trace leak", Severity: "low",
		Summary: "stack trace", Evidence: "GET /x -> trace",
	})
	if err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(rec.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if f.VulnClass != "info-disclosure" {
		t.Fatalf("stored class = %q, want canonical info-disclosure", f.VulnClass)
	}
	// Legacy row in the other vocabulary must still be found as a candidate.
	if _, err := d.Exec(`INSERT INTO findings(vulnclass,name,severity,status) VALUES('information-disclosure','legacy trace leak','low','confirmed')`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM findings WHERE name='legacy trace leak'`) })
	cands, err := d.FindFindingCandidates("info disclosure", rec.FindingID, 50)
	if err != nil {
		t.Fatal(err)
	}
	foundLegacy := false
	for _, c := range cands {
		if c.Name == "legacy trace leak" {
			foundLegacy = true
		}
	}
	if !foundLegacy {
		t.Fatalf("candidates missed the legacy spelling: %d candidates", len(cands))
	}
}
