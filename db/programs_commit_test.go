package db

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"obsidra/programs"
)

type commitFixture struct {
	t  *testing.T
	d  *DB
	id int64
}

func newCommitFixture(t *testing.T) *commitFixture {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	handle := fmt.Sprintf("commit-test-%d", time.Now().UnixNano())
	id, _, err := d.UpsertBountyProgram(&BountyProgram{Platform: "hackerone", Handle: handle, Name: "Commit test", Baseline: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM bounty_programs WHERE id = $1`, id) })
	return &commitFixture{t: t, d: d, id: id}
}

func scopeOf(assetType, id string) programs.ScopeItem {
	return programs.ScopeItem{AssetType: assetType, Identifier: id, EligibleForBounty: true, EligibleForSubmission: true, MaxSeverity: "high"}
}

// sync plans and commits one read the way the poller does.
func (f *commitFixture) sync(items []programs.ScopeItem, opts programs.SyncOptions) programs.ScopePlan {
	f.t.Helper()
	rows, err := f.d.ListProgramScope(f.id, true)
	if err != nil {
		f.t.Fatal(err)
	}
	stored := make([]programs.StoredScope, 0, len(rows))
	for _, r := range rows {
		stored = append(stored, r.Stored())
	}
	plan := programs.PlanScopeSync(stored, items, opts)
	var events []ProgramEventInput
	for i, ev := range programs.ScopeEvents(plan, items) {
		payload, _ := json.Marshal(ev.Payload)
		events = append(events, ProgramEventInput{Kind: ev.Kind, Summary: ev.Summary, Payload: payload,
			Dedupe: fmt.Sprintf("%s:%d:%d", ev.Kind, opts.Now.UnixNano(), i), Baseline: ev.Baseline})
	}
	if _, err := f.d.CommitProgramPoll(context.Background(), ProgramPollCommit{
		ProgramID: f.id, Plan: &plan, Events: events, Now: opts.Now,
		Update: ProgramPollUpdate{Name: "Commit test", ScopesSynced: true, Changed: len(plan.Changes) > 0},
	}); err != nil {
		for _, ev := range events {
			f.t.Logf("event %s payload=%q", ev.Kind, string(ev.Payload))
		}
		f.t.Fatalf("commit: %v", err)
	}
	return plan
}

func (f *commitFixture) row(identifier string) ProgramScopeRow {
	f.t.Helper()
	rows, err := f.d.ListProgramScope(f.id, true)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, r := range rows {
		if r.Identifier == identifier {
			return r
		}
	}
	f.t.Fatalf("no scope row for %q", identifier)
	return ProgramScopeRow{}
}

func (f *commitFixture) logChanges() []string {
	f.t.Helper()
	rows, err := f.d.Query(`SELECT change || ':' || identifier FROM program_scope_log WHERE program_id = $1 ORDER BY id`, f.id)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func (f *commitFixture) freshCount(since time.Time) int {
	f.t.Helper()
	var n int
	if err := f.d.QueryRow(`SELECT count(*) FROM program_scope WHERE program_id=$1 AND removed_at IS NULL AND added_at >= $2`, f.id, since).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func TestCommitProgramPollScopeLifecycle(t *testing.T) {
	f := newCommitFixture(t)
	t0 := time.Now().Add(-3 * time.Hour).Truncate(time.Second)

	// 1. Baseline: nothing is new, nothing is logged, one baseline event anchors history.
	dated := scopeOf("URL", "dated.example.com")
	dated.CreatedAt = t0.AddDate(-2, 0, 0)
	items := []programs.ScopeItem{dated, scopeOf("URL", "undated.example.com"), scopeOf("URL", "stays.example.com")}
	f.sync(items, programs.SyncOptions{Now: t0, Baseline: true, Complete: true})

	if r := f.row("dated.example.com"); r.AddedSource != "platform" || r.AddedAt == nil || !r.AddedAt.Equal(dated.CreatedAt) {
		t.Errorf("dated row: source=%q added=%v", r.AddedSource, r.AddedAt)
	}
	if r := f.row("undated.example.com"); r.AddedSource != "baseline" || r.AddedAt != nil {
		t.Errorf("undated row must be unknown: source=%q added=%v", r.AddedSource, r.AddedAt)
	}
	if got := f.freshCount(t0.Add(-24 * time.Hour)); got != 0 {
		t.Errorf("baseline produced %d fresh assets, want 0", got)
	}
	if got := f.logChanges(); len(got) != 0 {
		t.Errorf("baseline wrote scope log entries: %v", got)
	}
	var baselineEvents, otherEvents int
	_ = f.d.QueryRow(`SELECT count(*) FILTER (WHERE baseline), count(*) FILTER (WHERE NOT baseline) FROM program_events WHERE program_id=$1`, f.id).Scan(&baselineEvents, &otherEvents)
	if baselineEvents != 1 || otherEvents != 0 {
		t.Errorf("events: baseline=%d other=%d, want 1 and 0", baselineEvents, otherEvents)
	}
	var syncedSet bool
	_ = f.d.QueryRow(`SELECT scopes_synced_at IS NOT NULL FROM bounty_programs WHERE id=$1`, f.id).Scan(&syncedSet)
	if !syncedSet {
		t.Error("scopes_synced_at must be set by the same commit")
	}

	// 2. A genuinely new asset: observed, logged, and counted as fresh.
	t1 := t0.Add(time.Hour)
	items = append(items, scopeOf("URL", "new.example.com"))
	f.sync(items, programs.SyncOptions{Now: t1, Complete: true})
	if r := f.row("new.example.com"); r.AddedSource != "observed" || r.AddedAt == nil || !r.AddedAt.Equal(t1) {
		t.Errorf("new row: source=%q added=%v, want observed at %v", r.AddedSource, r.AddedAt, t1)
	}
	if got := f.freshCount(t0.Add(-24 * time.Hour)); got != 1 {
		t.Errorf("fresh assets = %d, want exactly the one real add", got)
	}
	if got := f.logChanges(); len(got) != 1 || got[0] != "added:new.example.com" {
		t.Errorf("log = %v", got)
	}

	// 3. Removal needs two consecutive misses.
	t2 := t1.Add(time.Hour)
	gone := items[:3] // drops new.example.com
	f.sync(gone, programs.SyncOptions{Now: t2, Complete: true})
	if r := f.row("new.example.com"); r.RemovedAt != nil || r.MissingCount != 1 {
		t.Errorf("after one miss: removed=%v missing=%d, want active with 1 miss", r.RemovedAt, r.MissingCount)
	}
	f.sync(gone, programs.SyncOptions{Now: t2.Add(time.Hour), Complete: true})
	if r := f.row("new.example.com"); r.RemovedAt == nil {
		t.Error("after two misses the asset must be removed")
	}
	if got := f.logChanges(); len(got) != 2 || got[1] != "removed:new.example.com" {
		t.Errorf("log = %v", got)
	}
	if got := f.freshCount(t0.Add(-24 * time.Hour)); got != 0 {
		t.Errorf("a removed asset must not count as fresh, got %d", got)
	}

	// 4. It comes back: re-added, dated now, distinct from a new asset.
	t3 := t2.Add(2 * time.Hour)
	f.sync(items, programs.SyncOptions{Now: t3, Complete: true})
	if r := f.row("new.example.com"); r.RemovedAt != nil || r.AddedSource != "readded" || !r.AddedAt.Equal(t3) {
		t.Errorf("readded row: removed=%v source=%q added=%v", r.RemovedAt, r.AddedSource, r.AddedAt)
	}

	// 5. An attribute edit is logged with the exact fields.
	edited := append([]programs.ScopeItem(nil), items...)
	edited[2].MaxSeverity = "critical"
	t4 := t3.Add(time.Hour)
	f.sync(edited, programs.SyncOptions{Now: t4, Complete: true})
	var fields string
	if err := f.d.QueryRow(`SELECT fields::text FROM program_scope_log WHERE program_id=$1 AND change='edited'`, f.id).Scan(&fields); err != nil {
		t.Fatalf("edited log row: %v", err)
	}
	var decoded []programs.ScopeFieldChange
	if err := json.Unmarshal([]byte(fields), &decoded); err != nil || len(decoded) != 1 || decoded[0].From != "high" || decoded[0].To != "critical" {
		t.Errorf("edited fields = %s (%v)", fields, err)
	}
}

// A commit is all or nothing: when the program row update fails, nothing the plan did
// may survive, otherwise scopes_synced_at would disagree with the stored baseline.
func TestCommitProgramPollIsAtomic(t *testing.T) {
	f := newCommitFixture(t)
	plan := programs.PlanScopeSync(nil, []programs.ScopeItem{scopeOf("URL", "a.example.com")},
		programs.SyncOptions{Now: time.Now(), Baseline: true, Complete: true})

	// A program id that does not exist makes the final row update fail after the scope
	// inserts would have been applied to a valid program, so use the real id for the
	// plan and break the update with an oversized state value instead.
	huge := make([]byte, 0)
	_ = huge
	_, err := f.d.CommitProgramPoll(context.Background(), ProgramPollCommit{
		ProgramID: f.id, Plan: &plan,
		Update: ProgramPollUpdate{Name: "x", ScopesSynced: true, BountyTable: json.RawMessage(`{not json`)},
	})
	if err == nil {
		t.Fatal("expected the invalid bounty table to fail the commit")
	}
	rows, _ := f.d.ListProgramScope(f.id, true)
	if len(rows) != 0 {
		t.Fatalf("a failed commit left %d scope rows behind", len(rows))
	}
}

func TestProgramBoardCountsOnlyRealAdds(t *testing.T) {
	f := newCommitFixture(t)
	old := scopeOf("URL", "old.example.com")
	old.CreatedAt = time.Now().AddDate(-1, 0, 0)
	recent := scopeOf("URL", "recent.example.com")
	recent.CreatedAt = time.Now().Add(-24 * time.Hour)
	f.sync([]programs.ScopeItem{old, recent, scopeOf("URL", "unknown.example.com")},
		programs.SyncOptions{Now: time.Now(), Baseline: true, Complete: true})

	board, err := f.d.ProgramBoard("hackerone", time.Now().AddDate(0, 0, -7), 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range board {
		if row.ID != f.id {
			continue
		}
		if row.FreshScope != 1 || row.TotalScope != 3 {
			t.Fatalf("fresh=%d total=%d, want 1 (only the platform-dated recent asset) and 3", row.FreshScope, row.TotalScope)
		}
		return
	}
	t.Fatal("program missing from the board")
}
