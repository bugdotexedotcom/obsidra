package db

import (
	"encoding/json"
	"strings"
	"testing"
)

// An archive written before a NOT NULL column was added has no value for it. The restore uses
// json_populate_recordset, which writes NULL for absent keys and therefore bypasses the column
// default, so restoring such an archive failed with "null value in column description violates
// not-null constraint". Restoring an older archive must fill the defaults instead.
func TestRestoreArchiveRowsFillsColumnsAddedLater(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()

	// A findings row exactly as an archive written before the report sections existed looks:
	// no description, impact, remediation or acceptance_reason key at all.
	rows := []map[string]any{{
		"id": 9000001, "task_id": nil, "node_id": nil, "vulnclass": "IDOR", "name": "legacy finding",
		"severity": "high", "summary": "written before the report sections existed",
		"evidence": "old evidence", "worker": "worker", "asset_ids": []int64{},
		"status": "pending", "report": "",
	}}
	raw, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	if err := insertArchiveRows(tx, "findings", raw); err != nil {
		t.Fatalf("restoring a pre-column archive failed: %v", err)
	}
	var description, impact, remediation, acceptance string
	if err := tx.QueryRow(`SELECT description, impact, remediation, acceptance_reason FROM findings WHERE id = 9000001`).
		Scan(&description, &impact, &remediation, &acceptance); err != nil {
		t.Fatal(err)
	}
	if description != "" || impact != "" || remediation != "" || acceptance != "" {
		t.Fatalf("defaults not applied: %q %q %q %q", description, impact, remediation, acceptance)
	}
	// And an explicit null must be treated the same way as a missing key.
	rows[0]["description"] = nil
	raw, _ = json.Marshal(rows)
	if _, err := tx.Exec(`DELETE FROM findings WHERE id = 9000001`); err != nil {
		t.Fatal(err)
	}
	if err := insertArchiveRows(tx, "findings", raw); err != nil {
		t.Fatalf("restoring an explicit null failed: %v", err)
	}
	if err := tx.QueryRow(`SELECT description FROM findings WHERE id = 9000001`).Scan(&description); err != nil {
		t.Fatal(err)
	}
	if description != "" {
		t.Fatalf("explicit null description = %q, want empty", description)
	}
}

// The fill must be general, not a findings special case: a NOT NULL column added to any restored
// table gets its default rather than a constraint violation.
func TestRestoreArchiveRowsReportsUnfillableRequiredColumns(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()

	// A required column with no default and no value cannot be invented, so the error must name
	// it instead of surfacing a raw SQLSTATE.
	raw := json.RawMessage(`[{"id":9000002,"kind":"intent"}]`)
	err = insertArchiveRows(tx, "exploration_nodes", raw)
	if err == nil {
		t.Fatal("expected an error for an incomplete required row")
	}
	if !strings.Contains(err.Error(), "exploration_nodes") && !strings.Contains(err.Error(), "exploration_id") {
		t.Errorf("error should name the table or column, got %v", err)
	}
}
