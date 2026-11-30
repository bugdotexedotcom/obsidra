package db

import (
	"testing"
	"time"
)

// TestProgramsWithUndatedScopeListsOnlyProgramsWithMissingDates: the dating backfill must
// pick exactly the programs that still have undated rows, or it re-reads the whole platform
// on every call and never terminates.
func TestProgramsWithUndatedScopeListsOnlyProgramsWithMissingDates(t *testing.T) {
	d := costDB(t)
	platform := "backfill-test-platform"
	datedID, _, err := d.UpsertBountyProgram(&BountyProgram{Platform: platform, Handle: "dated", Name: "Dated"})
	if err != nil {
		t.Fatal(err)
	}
	undatedID, _, err := d.UpsertBountyProgram(&BountyProgram{Platform: platform, Handle: "undated", Name: "Undated"})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	if _, err := d.Exec(`INSERT INTO program_scope (program_id, asset_type, identifier, added_at, added_source, first_seen_at, last_seen_at)
		VALUES ($1,'website','dated.example',$2,'platform',$2,$2)`, datedID, at); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO program_scope (program_id, asset_type, identifier, added_at, added_source, first_seen_at, last_seen_at)
		VALUES ($1,'website','undated.example',NULL,'baseline',$2,$2)`, undatedID, at); err != nil {
		t.Fatal(err)
	}

	got, err := d.ProgramsWithUndatedScope(platform, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Handle != "undated" {
		t.Fatalf("candidates = %+v, want only the program with undated scope", got)
	}
}

// TestDateUndatedScopeOnlyFillsMissingDates: a bound must never overwrite a real date, and
// it must report how many rows it changed so the caller can log progress.
func TestDateUndatedScopeOnlyFillsMissingDates(t *testing.T) {
	d := costDB(t)
	platform := "backfill-test-platform"
	id, _, err := d.UpsertBountyProgram(&BountyProgram{Platform: platform, Handle: "mixed", Name: "Mixed"})
	if err != nil {
		t.Fatal(err)
	}
	real := time.Date(2026, 11, 17, 21, 18, 1, 0, time.UTC)
	bound := time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC)
	if _, err := d.Exec(`INSERT INTO program_scope (program_id, asset_type, identifier, added_at, added_source, first_seen_at, last_seen_at)
		VALUES ($1,'website','real.example',$2,'history',$2,$2)`, id, real); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO program_scope (program_id, asset_type, identifier, added_at, added_source, first_seen_at, last_seen_at)
		VALUES ($1,'website','bound.example',NULL,'baseline',$2,$2)`, id, real); err != nil {
		t.Fatal(err)
	}

	n, err := d.DateUndatedScope(id, bound, "history_bound")
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("dated %d rows, want 1", n)
	}
	var source string
	var when time.Time
	if err := d.QueryRow(`SELECT added_source, added_at FROM program_scope WHERE program_id=$1 AND identifier='real.example'`, id).Scan(&source, &when); err != nil {
		t.Fatal(err)
	}
	if source != "history" || !when.Equal(real) {
		t.Fatalf("a real date was overwritten: %s %v", source, when)
	}
	if err := d.QueryRow(`SELECT added_source, added_at FROM program_scope WHERE program_id=$1 AND identifier='bound.example'`, id).Scan(&source, &when); err != nil {
		t.Fatal(err)
	}
	if source != "history_bound" || !when.Equal(bound) {
		t.Fatalf("bound row = %s %v, want history_bound %v", source, when, bound)
	}
}
