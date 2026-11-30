package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"obsidra/db"
	"obsidra/programs"
)

// scriptedSource is a programSource whose answers a test sets round by round.
type scriptedSource struct {
	scopes   []programs.ScopeItem
	scopeErr error
	enrich   func(*programs.Snapshot)
}

func (s *scriptedSource) ListPrograms(context.Context) ([]programs.Snapshot, error) { return nil, nil }

func (s *scriptedSource) FetchScopes(context.Context, string) ([]programs.ScopeItem, error) {
	return s.scopes, s.scopeErr
}

func (s *scriptedSource) FetchProgramStats(context.Context, string) (*programs.ProgramStats, programs.BountyTable, error) {
	return nil, programs.BountyTable{}, nil
}

func (s *scriptedSource) EnrichSnapshot(snap *programs.Snapshot) error {
	if s.enrich != nil {
		s.enrich(snap)
	}
	return nil
}

type pollFixture struct {
	t      *testing.T
	d      *db.DB
	poller *ProgramPoller
	id     int64
	handle string
	st     db.ProgramPollState
}

func newPollFixture(t *testing.T, platform string, baseline bool) *pollFixture {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	handle := fmt.Sprintf("poll-test-%d", time.Now().UnixNano())
	id, _, err := d.UpsertBountyProgram(&db.BountyProgram{Platform: platform, Handle: handle, Name: handle, Baseline: baseline})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM bounty_programs WHERE id = $1`, id)
		_, _ = d.Exec(`DELETE FROM notification_events WHERE snapshot->>'program_handle' = $1`, handle)
	})
	return &pollFixture{t: t, d: d, poller: newProgramPoller(d), id: id, handle: handle}
}

// round runs applyProgram the way pollPlatform does: the stored row is reloaded each time.
func (f *pollFixture) round(src programSource, snap programs.Snapshot, fetch bool) {
	f.t.Helper()
	prev, err := f.d.GetBountyProgram(f.id)
	if err != nil {
		f.t.Fatal(err)
	}
	snap.Handle = f.handle
	snap.Platform = prev.Platform
	if err := f.poller.applyProgram(context.Background(), src, snap,
		programRound{ID: f.id, Prev: prev, Baseline: prev.Baseline}, fetch, &f.st); err != nil {
		f.t.Fatalf("applyProgram: %v", err)
	}
}

func (f *pollFixture) activeScope() map[string]db.ProgramScopeRow {
	f.t.Helper()
	rows, err := f.d.ListProgramScope(f.id, false)
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[string]db.ProgramScopeRow{}
	for _, r := range rows {
		out[r.Identifier] = r
	}
	return out
}

func (f *pollFixture) newsEventKinds() []string {
	f.t.Helper()
	events, err := f.d.QueryProgramEvents(f.id, db.ProgramEventQuery{Limit: 50})
	if err != nil {
		f.t.Fatal(err)
	}
	var kinds []string
	for _, e := range events {
		kinds = append(kinds, e.Kind)
	}
	return kinds
}

func (f *pollFixture) alerts() []string {
	f.t.Helper()
	rows, err := f.d.Query(`SELECT kind FROM notification_events WHERE snapshot->>'program_handle' = $1 ORDER BY id`, f.handle)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		_ = rows.Scan(&k)
		out = append(out, k)
	}
	return out
}

func asScope(ids ...string) []programs.ScopeItem {
	out := make([]programs.ScopeItem, 0, len(ids))
	for _, id := range ids {
		out = append(out, programs.ScopeItem{AssetType: "URL", Identifier: id, EligibleForBounty: true, EligibleForSubmission: true, MaxSeverity: "high"})
	}
	return out
}

func openProgramSnap() programs.Snapshot {
	return programs.Snapshot{Name: "Poll test", State: "public_mode", SubmissionState: "open", OffersBounties: true, Policy: "Be kind."}
}

// The whole story through the real poller path and a real database: a program that
// existed before tracking reports nothing on its baseline read, then a genuinely new
// asset becomes news and exactly one alert, and the removal needs two reads.
func TestPollerLifecycleBaselineThenRealAddThenRemoval(t *testing.T) {
	f := newPollFixture(t, programs.PlatformHackerOne, true)
	src := &scriptedSource{scopes: asScope("a.example.com", "b.example.com")}

	f.round(src, openProgramSnap(), true)
	if got := f.activeScope(); len(got) != 2 {
		t.Fatalf("baseline stored %d assets, want 2", len(got))
	}
	for id, row := range f.activeScope() {
		if row.AddedAt != nil || row.AddedSource != "baseline" {
			t.Errorf("%s: added=%v source=%q, a baseline asset must have no add date", id, row.AddedAt, row.AddedSource)
		}
	}
	if kinds := f.newsEventKinds(); len(kinds) != 0 {
		t.Fatalf("a baseline read produced news: %v", kinds)
	}
	if alerts := f.alerts(); len(alerts) != 0 {
		t.Fatalf("a baseline read produced alerts: %v", alerts)
	}

	// A re-read with nothing different stays silent.
	f.round(src, openProgramSnap(), true)
	if kinds := f.newsEventKinds(); len(kinds) != 0 {
		t.Fatalf("an unchanged re-read produced news: %v", kinds)
	}

	// A real new asset.
	src.scopes = asScope("a.example.com", "b.example.com", "new.example.com")
	f.round(src, openProgramSnap(), true)
	scope := f.activeScope()
	if row := scope["new.example.com"]; row.AddedSource != "observed" || row.AddedAt == nil || time.Since(*row.AddedAt) > time.Minute {
		t.Fatalf("new asset = %+v, want observed just now", row)
	}
	if row := scope["a.example.com"]; row.AddedAt != nil {
		t.Errorf("an old asset was dated by the later read: %v", row.AddedAt)
	}
	if kinds := f.newsEventKinds(); len(kinds) != 1 || kinds[0] != "scope_changed" {
		t.Fatalf("news = %v, want one scope_changed", kinds)
	}
	if alerts := f.alerts(); len(alerts) != 1 || alerts[0] != "program_assets_added" {
		t.Fatalf("alerts = %v, want one program_assets_added", alerts)
	}

	// Gone for one read: still active. Gone for two: removed.
	src.scopes = asScope("a.example.com", "b.example.com")
	f.round(src, openProgramSnap(), true)
	if _, ok := f.activeScope()["new.example.com"]; !ok {
		t.Fatal("one missing read must not remove an asset")
	}
	f.round(src, openProgramSnap(), true)
	if _, ok := f.activeScope()["new.example.com"]; ok {
		t.Fatal("two missing reads must remove the asset")
	}
}

// A truncated listing keeps what it did not list, dates only what the platform dated, and
// never produces news or alerts.
func TestPollerTruncatedListingKeepsUnlistedEntries(t *testing.T) {
	f := newPollFixture(t, programs.PlatformHackerOne, true)
	src := &scriptedSource{scopes: asScope("keep-one.example.com", "keep-two.example.com")}
	f.round(src, openProgramSnap(), true)

	src.scopes = asScope("new.example.com")
	src.scopeErr = fmt.Errorf("%w: record cap", programs.ErrScopeListingTruncated)
	f.round(src, openProgramSnap(), true)

	scope := f.activeScope()
	if len(scope) != 3 {
		t.Fatalf("active scope = %d entries, want the two kept plus the new one", len(scope))
	}
	if row := scope["new.example.com"]; row.AddedAt != nil {
		t.Errorf("a truncated read dated an asset it cannot prove is new: %v", row.AddedAt)
	}
	if kinds := f.newsEventKinds(); len(kinds) != 0 {
		t.Errorf("a truncated read produced news: %v", kinds)
	}
	if alerts := f.alerts(); len(alerts) != 0 {
		t.Errorf("a truncated read produced alerts: %v", alerts)
	}
}

// HackenProof's sitemap-only rounds must keep everything the page taught us, and the
// first page read of an existing program must not read as it editing itself.
func TestPollerHackenProofKeepsPageDataAndBaselinesItsFirstRead(t *testing.T) {
	f := newPollFixture(t, programs.PlatformHackenProof, true)
	launch := time.Now().AddDate(-2, 0, 0)
	src := &scriptedSource{scopes: asScope("a.example.com"), enrich: func(s *programs.Snapshot) {
		s.Name = "Enriched Name"
		s.Policy = "Policy from the page."
		s.SubmissionState = "open"
		s.State = "live"
		s.OffersBounties = true
		s.StartedAcceptingAt = &launch
		s.BountyTable = programs.BountyTable{Rows: []programs.BountyRow{{Severity: "critical", Amount: 5000}}}
	}}
	listing := programs.Snapshot{Name: f.handle, OpenScope: true}

	f.round(src, listing, true)
	if kinds := f.newsEventKinds(); len(kinds) != 0 {
		t.Fatalf("the first page read produced news: %v", kinds)
	}
	row := f.activeScope()["a.example.com"]
	if row.AddedSource != "launch" || row.AddedAt == nil || row.AddedAt.Sub(launch).Abs() > time.Second {
		t.Fatalf("asset = %+v, want it dated by the launch date", row)
	}

	// A sitemap-only round afterwards must not blank anything.
	f.round(src, listing, false)
	stored, err := f.d.GetBountyProgram(f.id)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Name != "Enriched Name" || stored.Policy != "Policy from the page." || stored.SubmissionState != "open" || !stored.OffersBounties {
		t.Fatalf("a listing-only round erased page data: %+v", stored)
	}
	if kinds := f.newsEventKinds(); len(kinds) != 0 {
		t.Fatalf("a listing-only round produced news: %v", kinds)
	}
}

// A program announced after the platform was indexed alerts once, and its assets are new.
func TestPollerNewProgramAlertsOnceAndItsAssetsAreFresh(t *testing.T) {
	f := newPollFixture(t, programs.PlatformHackerOne, false)
	src := &scriptedSource{scopes: asScope("a.example.com", "b.example.com")}

	f.round(src, openProgramSnap(), true)
	if alerts := f.alerts(); len(alerts) != 1 || alerts[0] != "program_new" {
		t.Fatalf("alerts = %v, want exactly one program_new", alerts)
	}
	for id, row := range f.activeScope() {
		if row.AddedAt == nil || time.Since(*row.AddedAt) > time.Minute || row.AddedSource != "observed" {
			t.Errorf("%s of a brand new program must be dated now: %+v", id, row)
		}
	}
	var fresh int
	_ = f.d.QueryRow(`SELECT count(*) FROM program_scope WHERE program_id=$1 AND added_at > now() - interval '1 hour'`, f.id).Scan(&fresh)
	if fresh != 2 {
		t.Errorf("fresh assets = %d, want both", fresh)
	}

	f.round(src, openProgramSnap(), true)
	if alerts := f.alerts(); len(alerts) != 1 {
		t.Fatalf("a second read repeated the announcement: %v", alerts)
	}
	kinds := f.newsEventKinds()
	if len(kinds) != 1 || kinds[0] != "first_seen" {
		t.Fatalf("news = %v, want only the discovery", kinds)
	}
}
