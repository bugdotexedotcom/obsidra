package db

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func openInsightTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func insightTestProgram(t *testing.T, d *DB, handle string) int64 {
	t.Helper()
	handle = fmt.Sprintf("%s-%d", handle, time.Now().UnixNano())
	id, _, err := d.UpsertBountyProgram(&BountyProgram{Platform: "hackerone", Handle: handle, Name: "Insight test " + handle})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM bounty_programs WHERE id = $1`, id) })
	return id
}

func insightTestRow(programID int64, window int, hash string, priority int) ProgramInsightRow {
	return ProgramInsightRow{
		ProgramID: programID, WindowDays: window, InputHash: hash, Model: "model-a", ProfileName: "profile-a",
		Priority: priority, Verdict: "worth_a_look",
		Payload: json.RawMessage(fmt.Sprintf(`{"summary":"verdict for %s","reasons":[],"angles":[],"risks":[],"assets":[]}`, hash)),
	}
}

func mustSaveInsight(t *testing.T, d *DB, row ProgramInsightRow, replace bool) ProgramInsightRow {
	t.Helper()
	stored, written, err := d.SaveProgramInsight(row, replace)
	if err != nil {
		t.Fatal(err)
	}
	if !written {
		t.Fatalf("insight %s was not written", row.InputHash)
	}
	return stored
}

func TestSaveProgramInsightKeepsAnExistingVerdictUnlessReplaced(t *testing.T) {
	d := openInsightTestDB(t)
	id := insightTestProgram(t, d, "insight-save")

	first := mustSaveInsight(t, d, insightTestRow(id, 7, "h1", 40), false)
	if first.ID == 0 || first.CreatedAt.IsZero() || first.Priority != 40 || first.Model != "model-a" {
		t.Fatalf("stored row = %+v", first)
	}

	changed := insightTestRow(id, 7, "h1", 90)
	changed.Model = "model-b"
	changed.Payload = json.RawMessage(`{"summary":"second opinion","reasons":[],"angles":[],"risks":[],"assets":[]}`)
	if _, written, err := d.SaveProgramInsight(changed, false); err != nil || written {
		t.Fatalf("saving over an existing state without replace: written=%v err=%v, want it left alone", written, err)
	}
	kept, err := d.ProgramInsightByHash(id, 7, "h1")
	if err != nil || kept == nil {
		t.Fatalf("lookup: %v %v", kept, err)
	}
	if kept.Priority != 40 || kept.Model != "model-a" || !strings.Contains(string(kept.Payload), "verdict for h1") {
		t.Fatalf("the existing verdict was overwritten without replace: %+v", kept)
	}

	time.Sleep(20 * time.Millisecond)
	replaced := mustSaveInsight(t, d, changed, true)
	if replaced.ID != first.ID {
		t.Fatalf("replace created a second row: %d vs %d", replaced.ID, first.ID)
	}
	if replaced.Priority != 90 || replaced.Model != "model-b" || !strings.Contains(string(replaced.Payload), "second opinion") {
		t.Fatalf("replace did not overwrite: %+v", replaced)
	}
	if !replaced.CreatedAt.After(first.CreatedAt) {
		t.Fatalf("a replaced verdict must move to now: %s vs %s", replaced.CreatedAt, first.CreatedAt)
	}
}

func TestSaveProgramInsightValidatesInput(t *testing.T) {
	d := openInsightTestDB(t)
	id := insightTestProgram(t, d, "insight-validate")

	empty := insightTestRow(id, 7, "h", 10)
	empty.Payload = nil
	if _, _, err := d.SaveProgramInsight(empty, false); err == nil {
		t.Fatal("an empty payload must be rejected")
	}
	bad := insightTestRow(id, 7, "h", 10)
	bad.Payload = json.RawMessage(`not json`)
	if _, _, err := d.SaveProgramInsight(bad, false); err == nil {
		t.Fatal("a payload that is not JSON must be rejected by the database")
	}
	orphan := insightTestRow(-12345, 7, "h", 10)
	if _, _, err := d.SaveProgramInsight(orphan, false); err == nil {
		t.Fatal("an insight for a program that does not exist must be rejected")
	}
}

func TestLatestProgramInsightsReturnsTheNewestPerProgramAndWindow(t *testing.T) {
	d := openInsightTestDB(t)
	p1 := insightTestProgram(t, d, "insight-latest-a")
	p2 := insightTestProgram(t, d, "insight-latest-b")
	p3 := insightTestProgram(t, d, "insight-latest-c")

	for i, hash := range []string{"a1", "a2", "a3"} {
		mustSaveInsight(t, d, insightTestRow(p1, 7, hash, 10+i), false)
	}
	mustSaveInsight(t, d, insightTestRow(p1, 14, "a14", 77), false)
	mustSaveInsight(t, d, insightTestRow(p2, 7, "b1", 55), false)

	got, err := d.LatestProgramInsights([]int64{p1, p2, p3}, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d programs, want 2 (the third has no insight): %+v", len(got), got)
	}
	if got[p1].InputHash != "a3" || got[p1].Priority != 12 {
		t.Fatalf("program 1 latest = %+v, want the newest row a3", got[p1])
	}
	if got[p2].InputHash != "b1" {
		t.Fatalf("program 2 latest = %+v", got[p2])
	}
	if _, ok := got[p3]; ok {
		t.Fatal("a program without an insight must be absent, never invented")
	}

	other, err := d.LatestProgramInsights([]int64{p1, p2}, 14)
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 1 || other[p1].InputHash != "a14" {
		t.Fatalf("the 14 day window must not see 7 day rows: %+v", other)
	}

	none, err := d.LatestProgramInsights(nil, 7)
	if err != nil || len(none) != 0 {
		t.Fatalf("no ids: %v %v", none, err)
	}
}

func TestPromoteProgramInsightMakesAnOlderVerdictCurrentAgain(t *testing.T) {
	d := openInsightTestDB(t)
	id := insightTestProgram(t, d, "insight-promote")

	older := mustSaveInsight(t, d, insightTestRow(id, 7, "state-a", 60), false)
	mustSaveInsight(t, d, insightTestRow(id, 7, "state-b", 20), false)

	latest, _ := d.LatestProgramInsights([]int64{id}, 7)
	if latest[id].InputHash != "state-b" {
		t.Fatalf("latest = %s, want state-b", latest[id].InputHash)
	}
	time.Sleep(20 * time.Millisecond)
	promoted, err := d.PromoteProgramInsight(older.ID)
	if err != nil {
		t.Fatal(err)
	}
	if promoted.ID != older.ID || promoted.InputHash != "state-a" || !promoted.CreatedAt.After(older.CreatedAt) {
		t.Fatalf("promote must return the re-confirmed row, got %+v", promoted)
	}
	latest, _ = d.LatestProgramInsights([]int64{id}, 7)
	if latest[id].InputHash != "state-a" {
		t.Fatalf("after promote the latest = %s, want state-a", latest[id].InputHash)
	}
	if _, err := d.PromoteProgramInsight(-1); err == nil {
		t.Fatal("promoting a row that does not exist must be an error")
	}
}

func TestProgramInsightByHash(t *testing.T) {
	d := openInsightTestDB(t)
	id := insightTestProgram(t, d, "insight-hash")
	mustSaveInsight(t, d, insightTestRow(id, 7, "known", 33), false)

	hit, err := d.ProgramInsightByHash(id, 7, "known")
	if err != nil || hit == nil || hit.Priority != 33 {
		t.Fatalf("hit = %+v err = %v", hit, err)
	}
	for name, probe := range map[string]struct {
		window int
		hash   string
	}{"unknown hash": {7, "other"}, "other window": {14, "known"}} {
		miss, err := d.ProgramInsightByHash(id, probe.window, probe.hash)
		if err != nil || miss != nil {
			t.Errorf("%s: miss = %+v err = %v, want nil", name, miss, err)
		}
	}
}

func TestLatestProgramInsightAt(t *testing.T) {
	d := openInsightTestDB(t)
	id := insightTestProgram(t, d, "insight-at")
	saved := mustSaveInsight(t, d, insightTestRow(id, 7, "when", 5), false)

	at, ok, err := d.LatestProgramInsightAt()
	if err != nil || !ok {
		t.Fatalf("at=%v ok=%v err=%v", at, ok, err)
	}
	if at.Before(saved.CreatedAt) {
		t.Fatalf("latest generation time %s is older than a row stored just now (%s)", at, saved.CreatedAt)
	}
}

func TestPruneProgramInsightsKeepsTheNewestThreePerProgramAndWindow(t *testing.T) {
	d := openInsightTestDB(t)
	p1 := insightTestProgram(t, d, "insight-prune-a")
	p2 := insightTestProgram(t, d, "insight-prune-b")

	for i := 0; i < 5; i++ {
		mustSaveInsight(t, d, insightTestRow(p1, 7, fmt.Sprintf("seven-%d", i), i), false)
	}
	for i := 0; i < 4; i++ {
		mustSaveInsight(t, d, insightTestRow(p1, 14, fmt.Sprintf("fourteen-%d", i), i), false)
	}
	for i := 0; i < 2; i++ {
		mustSaveInsight(t, d, insightTestRow(p2, 7, fmt.Sprintf("other-%d", i), i), false)
	}

	if _, err := d.PruneProgramInsights(3); err != nil {
		t.Fatal(err)
	}
	remaining := func(program int64, window int) []string {
		rows, err := d.Query(`SELECT input_hash FROM program_insights WHERE program_id = $1 AND window_days = $2 ORDER BY created_at DESC, id DESC`, program, window)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var h string
			if err := rows.Scan(&h); err != nil {
				t.Fatal(err)
			}
			out = append(out, h)
		}
		return out
	}
	if got := strings.Join(remaining(p1, 7), ","); got != "seven-4,seven-3,seven-2" {
		t.Fatalf("7 day rows kept = %s, want the three newest", got)
	}
	if got := strings.Join(remaining(p1, 14), ","); got != "fourteen-3,fourteen-2,fourteen-1" {
		t.Fatalf("14 day rows kept = %s, want the three newest", got)
	}
	if got := strings.Join(remaining(p2, 7), ","); got != "other-1,other-0" {
		t.Fatalf("a program under the limit lost rows: %s", got)
	}

	if _, err := d.PruneProgramInsights(0); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(remaining(p1, 7), ","); got != "seven-4" {
		t.Fatalf("a keep below one is raised to one, kept %s", got)
	}
}

func TestInsightsDieWithTheirProgram(t *testing.T) {
	d := openInsightTestDB(t)
	id := insightTestProgram(t, d, "insight-cascade")
	mustSaveInsight(t, d, insightTestRow(id, 7, "gone", 1), false)
	if _, err := d.Exec(`DELETE FROM bounty_programs WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if hit, err := d.ProgramInsightByHash(id, 7, "gone"); err != nil || hit != nil {
		t.Fatalf("insight survived its program: %+v %v", hit, err)
	}
}

func TestRecentProgramEventsForProgramsSkipsBaselineAndOldEntries(t *testing.T) {
	d := openInsightTestDB(t)
	p1 := insightTestProgram(t, d, "insight-events-a")
	p2 := insightTestProgram(t, d, "insight-events-b")
	now := time.Now()

	add := func(program int64, kind, summary, dedupe string, at time.Time, baseline bool) {
		t.Helper()
		if _, err := d.Exec(`INSERT INTO program_events (program_id, kind, summary, dedupe, occurred_at, baseline)
			VALUES ($1, $2, $3, $4, $5, $6)`, program, kind, summary, dedupe, at, baseline); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 7; i++ {
		add(p1, "scope_changed", fmt.Sprintf("change %d", i), fmt.Sprintf("c%d", i), now.Add(-time.Duration(i)*time.Hour), false)
	}
	add(p1, "scope_baselined", "baseline capture", "base", now, true)
	add(p1, "policy_changed", "too old", "old", now.AddDate(0, 0, -40), false)
	add(p2, "paused", "paused submissions", "p2", now.Add(-time.Hour), false)

	got, err := d.RecentProgramEventsForPrograms([]int64{p1, p2}, now.AddDate(0, 0, -7), 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(got[p1]) != 5 {
		t.Fatalf("program 1 events = %d, want the cap of 5", len(got[p1]))
	}
	for i, e := range got[p1] {
		if want := fmt.Sprintf("change %d", i); e.Summary != want {
			t.Fatalf("event %d = %q, want %q (newest first, baseline and old entries excluded)", i, e.Summary, want)
		}
	}
	if len(got[p2]) != 1 || got[p2][0].Kind != "paused" {
		t.Fatalf("program 2 events = %+v", got[p2])
	}
	if empty, err := d.RecentProgramEventsForPrograms(nil, now, 5); err != nil || len(empty) != 0 {
		t.Fatalf("no ids: %v %v", empty, err)
	}
}
