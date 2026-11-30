package db

import (
	"fmt"
	"testing"
	"time"
)

// The tracker used to date assets by when this instance first read them and to record the
// first read of every aspect as a change. Existing data is therefore all baseline: this
// migration separates what is genuinely known (platform dates) from what is not.
func TestMigrateProgramFreshnessV1(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	sfx := time.Now().UnixNano()
	platform := fmt.Sprintf("mig-%d", sfx)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM program_poll_state WHERE platform=$1`, platform)
		_, _ = d.Exec(`DELETE FROM bounty_programs WHERE platform=$1`, platform)
	})

	var id int64
	if err := d.QueryRow(`INSERT INTO bounty_programs(platform, handle, name, last_change_at) VALUES ($1,'p','p', now()) RETURNING id`, platform).Scan(&id); err != nil {
		t.Fatal(err)
	}
	recent := time.Now().Add(-26 * time.Hour)
	old := time.Now().AddDate(-2, 0, 0)
	for _, row := range []struct {
		identifier string
		created    any
	}{{"recent", recent}, {"old", old}, {"nodate", nil}} {
		if _, err := d.Exec(`INSERT INTO program_scope(program_id, asset_type, identifier, platform_created_at, first_seen_at)
			VALUES ($1,'URL',$2,$3, now())`, id, row.identifier, row.created); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`INSERT INTO program_events(program_id, kind, summary, dedupe) VALUES ($1,'policy_changed','Policy edited','x'), ($1,'first_seen','seen','y')`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO program_poll_state(platform, poll_interval_seconds) VALUES ($1, 1200)`, platform); err != nil {
		t.Fatal(err)
	}

	// Force a rerun: the flag is global, the data of this test is not.
	if _, err := d.Exec(`DELETE FROM settings WHERE key = $1`, programsFreshnessFlag); err != nil {
		t.Fatal(err)
	}
	if err := d.migrateProgramFreshnessV1(); err != nil {
		t.Fatal(err)
	}

	var baseline bool
	var lastChange *time.Time
	if err := d.QueryRow(`SELECT baseline, last_change_at FROM bounty_programs WHERE id=$1`, id).Scan(&baseline, &lastChange); err != nil {
		t.Fatal(err)
	}
	if !baseline || lastChange != nil {
		t.Errorf("program: baseline=%v last_change_at=%v, want baseline and no last change", baseline, lastChange)
	}

	type scopeRow struct {
		source string
		added  *time.Time
	}
	got := map[string]scopeRow{}
	rows, err := d.Query(`SELECT identifier, added_source, added_at FROM program_scope WHERE program_id=$1`, id)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var ident, source string
		var added *time.Time
		if err := rows.Scan(&ident, &source, &added); err != nil {
			t.Fatal(err)
		}
		got[ident] = scopeRow{source, added}
	}
	rows.Close()
	if r := got["recent"]; r.source != "platform" || r.added == nil || r.added.Sub(recent).Abs() > time.Second {
		t.Errorf("recent asset: %+v, want the platform date", r)
	}
	if r := got["old"]; r.source != "platform" || r.added == nil || r.added.Sub(old).Abs() > time.Second {
		t.Errorf("old asset: %+v, want the platform date", r)
	}
	if r := got["nodate"]; r.source != "baseline" || r.added != nil {
		t.Errorf("undated asset must stay unknown, got %+v", r)
	}

	var nonBaselineEvents int
	_ = d.QueryRow(`SELECT count(*) FROM program_events WHERE program_id=$1 AND NOT baseline`, id).Scan(&nonBaselineEvents)
	if nonBaselineEvents != 0 {
		t.Errorf("%d pre-migration events still count as news", nonBaselineEvents)
	}

	var baselinedAt *time.Time
	var interval int
	_ = d.QueryRow(`SELECT baselined_at, poll_interval_seconds FROM program_poll_state WHERE platform=$1`, platform).Scan(&baselinedAt, &interval)
	if baselinedAt == nil {
		t.Error("an indexed platform must be marked baselined")
	}
	if interval != 600 {
		t.Errorf("default poll interval = %d, want it tightened to 600", interval)
	}

	// Idempotent: a second run must not touch rows written after the first.
	if _, err := d.Exec(`INSERT INTO program_events(program_id, kind, summary, dedupe, baseline) VALUES ($1,'scope_changed','real','z',false)`, id); err != nil {
		t.Fatal(err)
	}
	if err := d.migrateProgramFreshnessV1(); err != nil {
		t.Fatal(err)
	}
	_ = d.QueryRow(`SELECT count(*) FROM program_events WHERE program_id=$1 AND NOT baseline`, id).Scan(&nonBaselineEvents)
	if nonBaselineEvents != 1 {
		t.Errorf("a second run rewrote history: %d non-baseline events, want 1", nonBaselineEvents)
	}
}
