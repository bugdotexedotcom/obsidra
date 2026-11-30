package db

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"obsidra/programs"
)

// seedProgram creates a program and gives it a scope through the real commit path.
func seedProgram(t *testing.T, d *DB, platform, handle, state string, bounty, baseline bool, launched *time.Time) int64 {
	t.Helper()
	id, _, err := d.UpsertBountyProgram(&BountyProgram{Platform: platform, Handle: handle, Name: handle, Baseline: baseline})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM bounty_programs WHERE id = $1`, id) })
	if err := d.UpdateProgramAfterPoll(id, ProgramPollUpdate{
		Name: handle, SubmissionState: state, State: state, OffersBounties: bounty, StartedAcceptingAt: launched,
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func commitScope(t *testing.T, d *DB, id int64, items []programs.ScopeItem, opts programs.SyncOptions) programs.ScopePlan {
	t.Helper()
	rows, err := d.ListProgramScope(id, true)
	if err != nil {
		t.Fatal(err)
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
	if _, err := d.CommitProgramPoll(context.Background(), ProgramPollCommit{
		ProgramID: id, Plan: &plan, Events: events, Now: opts.Now,
		Update: ProgramPollUpdate{Name: "x", ScopesSynced: true, Changed: len(plan.Changes) > 0,
			SubmissionState: stateOf(d, id), State: stateOf(d, id)},
	}); err != nil {
		t.Fatal(err)
	}
	return plan
}

func stateOf(d *DB, id int64) string {
	var s string
	_ = d.QueryRow(`SELECT submission_state FROM bounty_programs WHERE id=$1`, id).Scan(&s)
	return s
}

func TestNewAssetsGroupsOnlyRealAddsByProgram(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	sfx := time.Now().UnixNano()
	now := time.Now()

	// a: baseline read, then two real adds one of which is bounty-less.
	a := seedProgram(t, d, "hackerone", fmt.Sprintf("na-a-%d", sfx), "open", true, true, nil)
	commitScope(t, d, a, []programs.ScopeItem{scopeOf("URL", "old-a.example.com")}, programs.SyncOptions{Now: now.Add(-48 * time.Hour), Baseline: true, Complete: true})
	extra := scopeOf("URL", "no-bounty.example.com")
	extra.EligibleForBounty = false
	commitScope(t, d, a, []programs.ScopeItem{scopeOf("URL", "old-a.example.com"), scopeOf("URL", "paid.example.com"), extra},
		programs.SyncOptions{Now: now.Add(-2 * time.Hour), Complete: true})

	// b: only a baseline: nothing to report.
	b := seedProgram(t, d, "hackenproof", fmt.Sprintf("na-b-%d", sfx), "open", true, true, nil)
	commitScope(t, d, b, []programs.ScopeItem{scopeOf("Web", "b.example.com")}, programs.SyncOptions{Now: now, Baseline: true, Complete: true})

	res, err := d.NewAssets(NewAssetsQuery{Since: now.Add(-24 * time.Hour), PerProgram: 8, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	var got *NewAssetGroup
	for i := range res.Groups {
		switch res.Groups[i].ProgramID {
		case a:
			got = &res.Groups[i]
		case b:
			t.Fatalf("a program with only a baseline must not be listed: %+v", res.Groups[i])
		}
	}
	if got == nil {
		t.Fatal("program with real adds missing")
	}
	if got.Count != 2 || got.BountyCount != 1 || len(got.Assets) != 2 {
		t.Fatalf("group = count %d bounty %d assets %d, want 2/1/2", got.Count, got.BountyCount, len(got.Assets))
	}
	if got.Assets[0].AddedAt.Before(got.Assets[1].AddedAt) {
		t.Errorf("assets must be newest first")
	}

	onlyBounty, err := d.NewAssets(NewAssetsQuery{Since: now.Add(-24 * time.Hour), BountyOnly: true, ProgramID: a, PerProgram: 8, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(onlyBounty.Groups) != 1 || onlyBounty.Groups[0].Count != 1 || onlyBounty.Groups[0].Assets[0].Identifier != "paid.example.com" {
		t.Fatalf("bounty-only = %+v", onlyBounty.Groups)
	}

	other, err := d.NewAssets(NewAssetsQuery{Since: now.Add(-24 * time.Hour), Platform: "hackenproof", PerProgram: 8, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range other.Groups {
		if g.ProgramID == a {
			t.Fatalf("platform filter leaked: %+v", g)
		}
	}
}

func TestScopeDiffIsNetOverTheWindow(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	id := seedProgram(t, d, "hackerone", fmt.Sprintf("diff-%d", time.Now().UnixNano()), "open", true, true, nil)
	base := time.Now().Add(-10 * 24 * time.Hour)
	keep, drop, flap := scopeOf("URL", "keep.example.com"), scopeOf("URL", "drop.example.com"), scopeOf("URL", "flap.example.com")
	commitScope(t, d, id, []programs.ScopeItem{keep, drop}, programs.SyncOptions{Now: base, Baseline: true, Complete: true})

	since := time.Now().Add(-3 * 24 * time.Hour)
	t1 := time.Now().Add(-48 * time.Hour)
	// flap is added and removed again inside the window: net nothing.
	commitScope(t, d, id, []programs.ScopeItem{keep, drop, flap}, programs.SyncOptions{Now: t1, Complete: true})
	edited := keep
	edited.MaxSeverity = "critical"
	commitScope(t, d, id, []programs.ScopeItem{edited, drop, flap}, programs.SyncOptions{Now: t1.Add(time.Hour), Complete: true})
	gone := []programs.ScopeItem{edited}
	commitScope(t, d, id, gone, programs.SyncOptions{Now: t1.Add(2 * time.Hour), Complete: true})
	commitScope(t, d, id, gone, programs.SyncOptions{Now: t1.Add(3 * time.Hour), Complete: true})

	diff, err := d.ScopeDiff(id, since, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if diff.Counts.Added != 0 || diff.Counts.Removed != 1 || diff.Counts.Edited != 1 {
		t.Fatalf("counts = %+v, want only the removal of drop and the edit of keep (flap nets to nothing)", diff.Counts)
	}
	if diff.Removed[0].Identifier != "drop.example.com" {
		t.Errorf("removed = %+v", diff.Removed)
	}
	if len(diff.Edited) != 1 || len(diff.Edited[0].Fields) != 1 || diff.Edited[0].Fields[0].To != "critical" {
		t.Errorf("edited = %+v", diff.Edited)
	}
	if diff.Added == nil || diff.Readded == nil {
		t.Errorf("empty lists must be [] and never nil so they marshal as arrays")
	}

	log, err := d.ScopeLog(id, ScopeLogQuery{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(log) < 4 {
		t.Fatalf("log has %d entries, want the add, edit and both removals at least", len(log))
	}
	if log[0].ID < log[len(log)-1].ID {
		t.Errorf("log must be newest first")
	}
}

func TestProgramCountsAreTruthful(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	before, err := d.ProgramCounts()
	if err != nil {
		t.Fatal(err)
	}
	sfx := time.Now().UnixNano()
	now := time.Now()
	recentLaunch := now.Add(-48 * time.Hour)

	// A baseline program with an old launch is not new; one launched two days ago is,
	// even though it is a baseline program; a program discovered after baselining is.
	oldBase := seedProgram(t, d, "hackerone", fmt.Sprintf("cnt-old-%d", sfx), "open", true, true, ptr(now.AddDate(-2, 0, 0)))
	_ = oldBase
	seedProgram(t, d, "hackerone", fmt.Sprintf("cnt-launched-%d", sfx), "open", true, true, &recentLaunch)
	seedProgram(t, d, "hackenproof", fmt.Sprintf("cnt-discovered-%d", sfx), "paused", true, false, nil)

	withScope := seedProgram(t, d, "hackerone", fmt.Sprintf("cnt-scope-%d", sfx), "closed", false, true, nil)
	commitScope(t, d, withScope, []programs.ScopeItem{scopeOf("URL", "x")}, programs.SyncOptions{Now: now.Add(-time.Hour), Baseline: true, Complete: true})
	commitScope(t, d, withScope, []programs.ScopeItem{scopeOf("URL", "x"), scopeOf("URL", "y")}, programs.SyncOptions{Now: now.Add(-30 * time.Minute), Complete: true})

	after, err := d.ProgramCounts()
	if err != nil {
		t.Fatal(err)
	}
	if got := after.Total - before.Total; got != 4 {
		t.Errorf("total grew by %d, want 4", got)
	}
	if got := after.NewPrograms24 - before.NewPrograms24; got != 1 {
		t.Errorf("new programs (24h) grew by %d, want 1: only the discovered one, the baseline ones were launched long ago", got)
	}
	if got := after.NewPrograms7 - before.NewPrograms7; got != 2 {
		t.Errorf("new programs (7d) grew by %d, want 2 (recent launch and the discovered one)", got)
	}
	if got := after.FreshScope24 - before.FreshScope24; got != 1 {
		t.Errorf("fresh assets (24h) grew by %d, want exactly the one real add", got)
	}
	if got := after.Closed - before.Closed; got != 1 {
		t.Errorf("closed grew by %d, want 1", got)
	}
	if got := after.Paused - before.Paused; got != 1 {
		t.Errorf("paused grew by %d, want 1", got)
	}
	if got := after.Open - before.Open; got != 2 {
		t.Errorf("open grew by %d, want 2", got)
	}
}

func ptr[T any](v T) *T { return &v }

func TestProgramFeedReturnsOnlyNewsAfterTheCursor(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	id := seedProgram(t, d, "hackerone", fmt.Sprintf("feed-%d", time.Now().UnixNano()), "open", true, false, nil)

	insert := func(kind, summary, payload string, baseline bool) {
		if _, err := d.Exec(`INSERT INTO program_events(program_id, kind, summary, payload, dedupe, baseline)
			VALUES ($1,$2,$3,NULLIF($4,'')::jsonb,$5,$6)`, id, kind, summary, payload, fmt.Sprintf("%s-%d", kind, time.Now().UnixNano()), baseline); err != nil {
			t.Fatal(err)
		}
	}
	cursor, err := d.ProgramFeedLatestID()
	if err != nil {
		t.Fatal(err)
	}
	insert("first_seen", "Tracking started", `{"baseline":true}`, true)                       // baseline: never news
	insert("policy_changed", "Policy edited", `{}`, false)                                    // not a feed kind
	insert("scope_changed", "Scope: 1 removed", `{"added_count":0,"removed_count":1}`, false) // no new asset
	insert("scope_changed", "Scope: 2 added", `{"added_count":2,"readded_count":0}`, false)   // news
	insert("first_seen", "New program discovered on HackerOne", `{"baseline":false}`, false)  // news
	insert("reopened", "Submissions reopened", `{}`, false)                                   // news

	events, err := d.ProgramFeed(cursor, 50, nil)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, e := range events {
		if e.ProgramID == id {
			kinds = append(kinds, e.Kind)
		}
	}
	want := []string{"scope_changed", "first_seen", "reopened"}
	if fmt.Sprint(kinds) != fmt.Sprint(want) {
		t.Fatalf("feed kinds = %v, want %v (oldest first, news only)", kinds, want)
	}

	onlyAssets, err := d.ProgramFeed(cursor, 50, []string{"assets"})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, e := range onlyAssets {
		if e.ProgramID == id {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("assets-only feed returned %d program events, want 1", count)
	}

	latest, err := d.ProgramFeedLatestID()
	if err != nil {
		t.Fatal(err)
	}
	if latest <= cursor {
		t.Fatalf("latest id %d did not advance past %d", latest, cursor)
	}
}

// A client's cursor is the newest event id of ANY kind: a baseline event is not shown but
// it must still move the cursor, otherwise a fresh instance reports 0, which clients read
// as "never polled", and the first real event would be skipped.
func TestProgramFeedCursorAdvancesOnBaselineEvents(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	id := seedProgram(t, d, "hackerone", fmt.Sprintf("cursor-%d", time.Now().UnixNano()), "open", true, true, nil)
	before, err := d.ProgramFeedLatestID()
	if err != nil {
		t.Fatal(err)
	}
	var eventID int64
	if err := d.QueryRow(`INSERT INTO program_events(program_id, kind, summary, dedupe, baseline)
		VALUES ($1,'first_seen','Tracking started','first_seen', true) RETURNING id`, id).Scan(&eventID); err != nil {
		t.Fatal(err)
	}
	after, err := d.ProgramFeedLatestID()
	if err != nil {
		t.Fatal(err)
	}
	if after < eventID || after <= before {
		t.Fatalf("cursor = %d (was %d), want it at or past the baseline event %d", after, before, eventID)
	}
	events, err := d.ProgramFeed(before, 50, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.ID == eventID {
			t.Fatalf("a baseline event must move the cursor without being delivered")
		}
	}
}

func TestScopeDueSelectionIsTieredAndOverdueFirst(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	sfx := time.Now().UnixNano()
	platform := fmt.Sprintf("tier-%d", sfx)
	now := time.Now()
	mk := func(name, state string, bounty bool, synced *time.Time) int64 {
		id := seedProgram(t, d, platform, name, state, bounty, true, nil)
		if synced != nil {
			if _, err := d.Exec(`UPDATE bounty_programs SET scopes_synced_at=$2 WHERE id=$1`, id, *synced); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	never := mk("never", "open", true, nil)
	hotDue := mk("hot-due", "open", true, ptr(now.Add(-50*time.Minute)))
	mk("hot-fresh", "open", true, ptr(now.Add(-10*time.Minute)))
	warmDue := mk("warm-due", "open", false, ptr(now.Add(-4*time.Hour)))
	mk("warm-fresh", "open", false, ptr(now.Add(-1*time.Hour)))
	mk("cold-fresh", "closed", true, ptr(now.Add(-5*time.Hour)))
	coldDue := mk("cold-due", "closed", true, ptr(now.Add(-26*time.Hour)))

	due, err := d.ProgramsDueForScopeSync(platform, now, programs.HotRefresh, programs.WarmRefresh, programs.ColdRefresh, 100)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, p := range due {
		ids = append(ids, p.ID)
	}
	if len(ids) != 4 || ids[0] != never {
		t.Fatalf("due = %v, want never-read first and exactly four programs", ids)
	}
	set := map[int64]bool{}
	for _, id := range ids {
		set[id] = true
	}
	for _, id := range []int64{hotDue, warmDue, coldDue} {
		if !set[id] {
			t.Errorf("program %d should be due", id)
		}
	}
	// The hot program is 1.67x overdue, the warm 1.33x and the cold 1.08x: most
	// overdue (relative to its own tier) first.
	if !(indexOfID(ids, hotDue) < indexOfID(ids, warmDue) && indexOfID(ids, warmDue) < indexOfID(ids, coldDue)) {
		t.Errorf("order = %v, want most overdue relative to its tier first", ids)
	}

	limited, _ := d.ProgramsDueForScopeSync(platform, now, programs.HotRefresh, programs.WarmRefresh, programs.ColdRefresh, 2)
	if len(limited) != 2 {
		t.Errorf("limit not applied: %d", len(limited))
	}
}

func indexOfID(ids []int64, id int64) int {
	for i, v := range ids {
		if v == id {
			return i
		}
	}
	return -1
}

func TestProgramScopeAggregatesAndRemovedScope(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	now := time.Now()
	id := seedProgram(t, d, "hackerone", fmt.Sprintf("agg-%d", now.UnixNano()), "open", true, true, nil)
	keep, drop := scopeOf("URL", "keep.example.com"), scopeOf("URL", "drop.example.com")
	commitScope(t, d, id, []programs.ScopeItem{keep, drop}, programs.SyncOptions{Now: now.Add(-72 * time.Hour), Baseline: true, Complete: true})
	extra := scopeOf("URL", "extra.example.com")
	commitScope(t, d, id, []programs.ScopeItem{keep, drop, extra}, programs.SyncOptions{Now: now.Add(-2 * time.Hour), Complete: true})
	commitScope(t, d, id, []programs.ScopeItem{keep, extra}, programs.SyncOptions{Now: now.Add(-time.Hour), Complete: true})
	commitScope(t, d, id, []programs.ScopeItem{keep, extra}, programs.SyncOptions{Now: now.Add(-30 * time.Minute), Complete: true})

	agg, err := d.ProgramScopeAggregates([]int64{id}, now.AddDate(0, 0, -7))
	if err != nil {
		t.Fatal(err)
	}
	got := agg[id]
	if got.Total != 2 || got.Fresh != 1 || got.NewestAt == nil || now.Sub(*got.NewestAt) > 3*time.Hour {
		t.Fatalf("aggregate = %+v, want 2 active, 1 fresh, newest about two hours ago", got)
	}

	removed, err := d.RecentlyRemovedScope(id, now.AddDate(0, 0, -30), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0].Identifier != "drop.example.com" || removed[0].RemovedAt == nil {
		t.Fatalf("removed = %+v", removed)
	}
}

func TestListBountyProgramsFreshFilterAndSort(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	now := time.Now()
	platform := fmt.Sprintf("fresh-%d", now.UnixNano())
	mk := func(name string, adds int) int64 {
		id := seedProgram(t, d, platform, name, "open", true, true, nil)
		commitScope(t, d, id, []programs.ScopeItem{scopeOf("URL", "base-"+name)}, programs.SyncOptions{Now: now.Add(-48 * time.Hour), Baseline: true, Complete: true})
		items := []programs.ScopeItem{scopeOf("URL", "base-"+name)}
		for i := 0; i < adds; i++ {
			items = append(items, scopeOf("URL", fmt.Sprintf("new-%s-%d", name, i)))
		}
		if adds > 0 {
			commitScope(t, d, id, items, programs.SyncOptions{Now: now.Add(-time.Hour), Complete: true})
		}
		return id
	}
	quiet := mk("quiet", 0)
	few := mk("few", 1)
	many := mk("many", 3)

	fresh, err := d.ListBountyPrograms(ProgramFilter{Platform: platform, FreshOnly: true, Sort: "fresh", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(fresh) != 2 || fresh[0].ID != many || fresh[1].ID != few {
		t.Fatalf("fresh list = %v, want [many few] and not the quiet program", programIDs(fresh))
	}
	all, err := d.ListBountyPrograms(ProgramFilter{Platform: platform, Sort: "fresh", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 || all[0].ID != many || all[2].ID != quiet {
		t.Fatalf("fresh-sorted list = %v, want many first and quiet last", programIDs(all))
	}
}

func programIDs(list []BountyProgram) []int64 {
	out := make([]int64, 0, len(list))
	for _, p := range list {
		out = append(out, p.ID)
	}
	return out
}

// Passing a nil slice for an unset kind filter sends SQL NULL, and cardinality(NULL) is
// NULL, which silently filtered out every row. Each combination of filters must return
// what it says.
func TestProgramEventQueriesFilterByKindAndBaseline(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	id := seedProgram(t, d, "hackerone", fmt.Sprintf("evq-%d", time.Now().UnixNano()), "open", true, true, nil)
	add := func(kind string, baseline bool) {
		if _, err := d.Exec(`INSERT INTO program_events(program_id, kind, summary, dedupe, baseline) VALUES ($1,$2,$2,$3,$4)`,
			id, kind, fmt.Sprintf("%s-%d", kind, time.Now().UnixNano()), baseline); err != nil {
			t.Fatal(err)
		}
	}
	add("first_seen", true)
	add("scope_baselined", true)
	add("scope_changed", false)
	add("policy_changed", false)
	add("bounty_changed", false)

	kinds := func(q ProgramEventQuery) map[string]bool {
		events, err := d.QueryProgramEvents(id, q)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, e := range events {
			out[e.Kind] = true
		}
		return out
	}
	if got := kinds(ProgramEventQuery{}); len(got) != 3 || got["first_seen"] || got["scope_baselined"] {
		t.Errorf("default = %v, want only the three news events", got)
	}
	if got := kinds(ProgramEventQuery{IncludeBaseline: true}); len(got) != 5 {
		t.Errorf("with baseline = %v, want all five", got)
	}
	if got := kinds(ProgramEventQuery{Kind: "scope_changed"}); len(got) != 1 || !got["scope_changed"] {
		t.Errorf("one kind = %v", got)
	}
	if got := kinds(ProgramEventQuery{Kind: "scope_changed, policy_changed"}); len(got) != 2 {
		t.Errorf("two kinds = %v", got)
	}
	if got := kinds(ProgramEventQuery{Kind: "first_seen"}); len(got) != 0 {
		t.Errorf("a baseline kind without the baseline flag = %v, want none", got)
	}
	if got := kinds(ProgramEventQuery{Kind: "first_seen", IncludeBaseline: true}); len(got) != 1 {
		t.Errorf("a baseline kind with the flag = %v, want one", got)
	}

	list, err := d.ListProgramEvents(id, 10, 0, "")
	if err != nil || len(list) != 3 {
		t.Errorf("ListProgramEvents = %d events, %v; want 3", len(list), err)
	}

	recent, err := d.ListRecentProgramEvents(500, 0, "", "hackerone")
	if err != nil {
		t.Fatal(err)
	}
	mine := 0
	for _, e := range recent {
		if e.ProgramID == id {
			mine++
			if e.Baseline {
				t.Errorf("the global feed returned a baseline event: %+v", e)
			}
		}
	}
	if mine != 3 {
		t.Errorf("global feed returned %d of this program's events, want its 3 news events", mine)
	}
	recentOne, err := d.ListRecentProgramEvents(500, 0, "scope_changed", "")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range recentOne {
		found = found || e.ProgramID == id
		if e.Kind != "scope_changed" {
			t.Errorf("kind filter leaked %q", e.Kind)
		}
	}
	if !found {
		t.Error("kind-filtered global feed lost the event")
	}
}

// The diff and the New view must agree. A platform dates its own assets, so an asset the
// platform created three days ago was added inside a 7 day window even though this
// instance only met it on its baseline read, which writes no change log.
func TestScopeDiffIncludesPlatformDatedAssetsOfTheWindow(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	now := time.Now()
	id := seedProgram(t, d, "hackerone", fmt.Sprintf("diffdated-%d", now.UnixNano()), "open", true, true, nil)

	recent := scopeOf("URL", "recent.example.com")
	recent.CreatedAt = now.Add(-72 * time.Hour)
	old := scopeOf("URL", "old.example.com")
	old.CreatedAt = now.AddDate(-1, 0, 0)
	unknown := scopeOf("URL", "unknown.example.com")
	commitScope(t, d, id, []programs.ScopeItem{recent, old, unknown}, programs.SyncOptions{Now: now.Add(-time.Hour), Baseline: true, Complete: true})
	watched := scopeOf("URL", "watched.example.com")
	commitScope(t, d, id, []programs.ScopeItem{recent, old, unknown, watched}, programs.SyncOptions{Now: now.Add(-10 * time.Minute), Complete: true})

	diff, err := d.ScopeDiff(id, now.AddDate(0, 0, -7), now)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]ScopeDiffEntry{}
	for _, e := range diff.Added {
		got[e.Identifier] = e
	}
	if len(got) != 2 || got["recent.example.com"].Identifier == "" || got["watched.example.com"].Identifier == "" {
		t.Fatalf("added = %v, want the platform-dated recent asset and the watched one, not the old or unknown", got)
	}
	if e := got["recent.example.com"]; e.PlatformAt == nil || e.At.Sub(recent.CreatedAt).Abs() > time.Second {
		t.Errorf("a platform-dated add must carry the platform date: %+v", e)
	}
	if diff.Counts.Added != 2 {
		t.Errorf("count = %d", diff.Counts.Added)
	}

	// The same window through the New view must say the same thing.
	res, err := d.NewAssets(NewAssetsQuery{Since: now.AddDate(0, 0, -7), ProgramID: id, PerProgram: 8, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Groups) != 1 || res.Groups[0].Count != diff.Counts.Added {
		t.Fatalf("new assets count %v disagrees with the diff %d", res.Groups, diff.Counts.Added)
	}
}
