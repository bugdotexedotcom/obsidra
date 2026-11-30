package programs

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

var syncNow = time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)

func item(assetType, id string) ScopeItem {
	return ScopeItem{AssetType: assetType, Identifier: id, EligibleForBounty: true, EligibleForSubmission: true, MaxSeverity: "high"}
}

func stored(id int64, it ScopeItem, source string, addedAt *time.Time) StoredScope {
	return StoredScope{ID: id, Item: it, AddedAt: addedAt, AddedSource: source}
}

func at(d time.Duration) *time.Time {
	t := syncNow.Add(d)
	return &t
}

func insertFor(plan ScopePlan, identifier string) (PlannedInsert, bool) {
	for _, in := range plan.Inserts {
		if in.Item.Identifier == identifier {
			return in, true
		}
	}
	return PlannedInsert{}, false
}

// The first complete read of a program reports its whole existing scope. None of it
// is news: it must never be dated "now", and it must produce no change.
func TestBaselineSyncNeverDatesAssetsAsNew(t *testing.T) {
	plan := PlanScopeSync(nil, []ScopeItem{item("URL", "a.example.com"), item("URL", "b.example.com")},
		SyncOptions{Now: syncNow, Baseline: true, Complete: true})

	if !plan.Baseline {
		t.Fatal("plan must report itself as a baseline")
	}
	if len(plan.Inserts) != 2 {
		t.Fatalf("inserts = %d, want 2", len(plan.Inserts))
	}
	for _, in := range plan.Inserts {
		if in.AddedAt != nil || in.AddedSource != AddedBaseline {
			t.Errorf("%s: added_at=%v source=%q, want unknown (nil, baseline)", in.Item.Identifier, in.AddedAt, in.AddedSource)
		}
	}
	if len(plan.Changes) != 0 {
		t.Fatalf("a baseline read produced changes: %+v", plan.Changes)
	}
}

// HackerOne gives every asset its own creation date, so even on the first read an
// asset created two days ago is genuinely recent and one created years ago is not.
func TestBaselineSyncUsesPlatformDates(t *testing.T) {
	recent := item("URL", "new.example.com")
	recent.CreatedAt = syncNow.Add(-48 * time.Hour)
	old := item("URL", "old.example.com")
	old.CreatedAt = syncNow.AddDate(-3, 0, 0)

	plan := PlanScopeSync(nil, []ScopeItem{recent, old}, SyncOptions{Now: syncNow, Baseline: true, Complete: true})

	newIn, _ := insertFor(plan, "new.example.com")
	if newIn.AddedSource != AddedPlatform || newIn.AddedAt == nil || !newIn.AddedAt.Equal(recent.CreatedAt) {
		t.Errorf("recent asset: %+v, want platform date %v", newIn, recent.CreatedAt)
	}
	oldIn, _ := insertFor(plan, "old.example.com")
	if oldIn.AddedSource != AddedPlatform || !oldIn.AddedAt.Equal(old.CreatedAt) {
		t.Errorf("old asset: %+v, want platform date %v", oldIn, old.CreatedAt)
	}
	if len(plan.Changes) != 0 {
		t.Fatalf("baseline produced changes: %+v", plan.Changes)
	}
}

// Without per-asset dates the program's launch date is the only anchor. It is a lower
// bound on the real date, so an old program never looks fresh and a program launched
// yesterday does.
func TestBaselineSyncFallsBackToLaunchDate(t *testing.T) {
	launch := syncNow.AddDate(-4, 0, 0)
	plan := PlanScopeSync(nil, []ScopeItem{item("Web", "a.example.com")},
		SyncOptions{Now: syncNow, Baseline: true, Complete: true, LaunchedAt: &launch})

	in, _ := insertFor(plan, "a.example.com")
	if in.AddedSource != AddedLaunch || in.AddedAt == nil || !in.AddedAt.Equal(launch) {
		t.Fatalf("got %+v, want launch-dated %v", in, launch)
	}
}

// A program that appears after its platform was indexed, or any asset that shows up on
// a later read of a complete listing, was watched appearing: that is real news.
func TestLaterSyncRecordsObservedAdds(t *testing.T) {
	existing := []StoredScope{stored(1, item("URL", "a.example.com"), AddedBaseline, nil)}
	plan := PlanScopeSync(existing,
		[]ScopeItem{item("URL", "a.example.com"), item("URL", "fresh.example.com")},
		SyncOptions{Now: syncNow, Complete: true})

	in, ok := insertFor(plan, "fresh.example.com")
	if !ok {
		t.Fatal("new asset was not planned for insert")
	}
	if in.AddedSource != AddedObserved || in.AddedAt == nil || !in.AddedAt.Equal(syncNow) {
		t.Fatalf("got %+v, want observed at now", in)
	}
	if len(plan.Changes) != 1 || plan.Changes[0].Kind != ScopeAdded || plan.Changes[0].Item.Identifier != "fresh.example.com" {
		t.Fatalf("changes = %+v, want exactly one added", plan.Changes)
	}
	if !reflect.DeepEqual(plan.SeenIDs, []int64{1}) {
		t.Fatalf("seen = %v, want the unchanged row", plan.SeenIDs)
	}
}

// An observed add must use the time we saw it even when the platform's own date is old:
// an asset that was hidden or archived and then listed is new to the hunter.
func TestObservedAddIgnoresOldPlatformDate(t *testing.T) {
	it := item("URL", "revealed.example.com")
	it.CreatedAt = syncNow.AddDate(-2, 0, 0)
	existing := []StoredScope{stored(1, item("URL", "a.example.com"), AddedBaseline, nil)}

	plan := PlanScopeSync(existing, []ScopeItem{item("URL", "a.example.com"), it}, SyncOptions{Now: syncNow, Complete: true})
	in, _ := insertFor(plan, "revealed.example.com")
	if in.AddedSource != AddedObserved || !in.AddedAt.Equal(syncNow) {
		t.Fatalf("got %+v, want observed at now despite the old platform date", in)
	}
}

// A truncated listing cannot prove anything is new: a shifting page window would turn
// old assets into false "adds". Such reads never produce changes and never use now.
func TestIncompleteListingNeverClaimsNewAssets(t *testing.T) {
	old := item("URL", "old.example.com")
	old.CreatedAt = syncNow.AddDate(-1, 0, 0)
	noDate := item("URL", "nodate.example.com")
	existing := []StoredScope{stored(1, item("URL", "a.example.com"), AddedBaseline, nil)}

	plan := PlanScopeSync(existing, []ScopeItem{old, noDate}, SyncOptions{Now: syncNow, Complete: false})

	if len(plan.Changes) != 0 {
		t.Fatalf("incomplete listing produced changes: %+v", plan.Changes)
	}
	oldIn, _ := insertFor(plan, "old.example.com")
	if oldIn.AddedSource != AddedPlatform || !oldIn.AddedAt.Equal(old.CreatedAt) {
		t.Errorf("dated asset: %+v", oldIn)
	}
	noIn, _ := insertFor(plan, "nodate.example.com")
	if noIn.AddedSource != AddedBaseline || noIn.AddedAt != nil {
		t.Errorf("undated asset must stay unknown, got %+v", noIn)
	}
	if len(plan.MissIDs) != 0 || len(plan.RemoveIDs) != 0 {
		t.Errorf("an incomplete listing must not account misses or removals: miss=%v remove=%v", plan.MissIDs, plan.RemoveIDs)
	}
}

// One missing read must not remove an asset (a glitch would otherwise remove it and
// later report a bogus re-add). The second consecutive miss does.
func TestRemovalNeedsTwoConsecutiveMisses(t *testing.T) {
	kept := item("URL", "kept.example.com")
	gone := item("URL", "gone.example.com")
	rows := []StoredScope{stored(1, kept, AddedBaseline, nil), stored(2, gone, AddedBaseline, nil)}

	first := PlanScopeSync(rows, []ScopeItem{kept}, SyncOptions{Now: syncNow, Complete: true})
	if !reflect.DeepEqual(first.MissIDs, []int64{2}) || len(first.RemoveIDs) != 0 || len(first.Changes) != 0 {
		t.Fatalf("first miss: miss=%v remove=%v changes=%+v, want only a miss", first.MissIDs, first.RemoveIDs, first.Changes)
	}

	rows[1].MissingCount = 1
	second := PlanScopeSync(rows, []ScopeItem{kept}, SyncOptions{Now: syncNow, Complete: true})
	if !reflect.DeepEqual(second.RemoveIDs, []int64{2}) {
		t.Fatalf("second miss: remove=%v, want [2]", second.RemoveIDs)
	}
	if len(second.Changes) != 1 || second.Changes[0].Kind != ScopeRemoved || second.Changes[0].Item.Identifier != "gone.example.com" {
		t.Fatalf("changes = %+v, want one removal", second.Changes)
	}
}

// A listing that comes back empty is a platform glitch or a hidden program, not a
// scope wipe: nothing is accounted against the stored assets.
func TestEmptyListingNeverRemovesAnything(t *testing.T) {
	rows := []StoredScope{stored(1, item("URL", "a.example.com"), AddedBaseline, nil)}
	rows[0].MissingCount = 5
	plan := PlanScopeSync(rows, nil, SyncOptions{Now: syncNow, Complete: true})
	if len(plan.RemoveIDs) != 0 || len(plan.MissIDs) != 0 || len(plan.Changes) != 0 {
		t.Fatalf("empty listing changed state: %+v", plan)
	}
}

// An asset that left and returned is reported as re-added with a fresh date, distinct
// from a brand new asset.
func TestReaddOfRemovedAsset(t *testing.T) {
	removedAt := syncNow.Add(-72 * time.Hour)
	row := stored(7, item("URL", "back.example.com"), AddedObserved, at(-240*time.Hour))
	row.RemovedAt = &removedAt

	plan := PlanScopeSync([]StoredScope{row}, []ScopeItem{item("URL", "back.example.com")}, SyncOptions{Now: syncNow, Complete: true})

	if len(plan.Readds) != 1 || plan.Readds[0].ID != 7 || !plan.Readds[0].AddedAt.Equal(syncNow) {
		t.Fatalf("readds = %+v", plan.Readds)
	}
	if len(plan.Inserts) != 0 {
		t.Fatalf("a returning asset must be revived, not inserted: %+v", plan.Inserts)
	}
	if len(plan.Changes) != 1 || plan.Changes[0].Kind != ScopeReadded {
		t.Fatalf("changes = %+v, want one re-add", plan.Changes)
	}
}

// Attribute edits are reported with the exact fields, once, and unchanged rows are
// only touched.
func TestEditedAttributesAreReportedWithFields(t *testing.T) {
	before := item("URL", "api.example.com")
	after := before
	after.MaxSeverity = "critical"
	after.Instruction = "now includes the v2 API"
	rows := []StoredScope{stored(3, before, AddedPlatform, at(-24*time.Hour)), stored(4, item("URL", "same.example.com"), AddedBaseline, nil)}

	plan := PlanScopeSync(rows, []ScopeItem{after, item("URL", "same.example.com")}, SyncOptions{Now: syncNow, Complete: true})

	if len(plan.Edits) != 1 || plan.Edits[0].ID != 3 {
		t.Fatalf("edits = %+v", plan.Edits)
	}
	fields := map[string]ScopeFieldChange{}
	for _, f := range plan.Edits[0].Fields {
		fields[f.Field] = f
	}
	if f := fields["max severity"]; f.From != "high" || f.To != "critical" {
		t.Errorf("max severity change = %+v", f)
	}
	if _, ok := fields["instruction"]; !ok {
		t.Errorf("instruction change missing: %+v", plan.Edits[0].Fields)
	}
	if len(plan.Changes) != 1 || plan.Changes[0].Kind != ScopeEdited {
		t.Fatalf("changes = %+v", plan.Changes)
	}
	if !reflect.DeepEqual(plan.SeenIDs, []int64{4}) {
		t.Fatalf("seen = %v, want only the untouched row", plan.SeenIDs)
	}
}

// A row first stored without a date gets one the moment a source can supply it, but
// an asset we watched appear keeps its observed time.
func TestUndatedRowsAreUpgradedButObservedRowsAreNot(t *testing.T) {
	launch := syncNow.AddDate(-2, 0, 0)
	dated := item("URL", "late-date.example.com")
	dated.CreatedAt = syncNow.AddDate(-1, 0, 0)
	rows := []StoredScope{
		stored(1, item("URL", "undated.example.com"), AddedBaseline, nil),
		stored(2, item("URL", "late-date.example.com"), AddedBaseline, nil),
		stored(3, item("URL", "watched.example.com"), AddedObserved, at(-time.Hour)),
	}
	incoming := []ScopeItem{item("URL", "undated.example.com"), dated, item("URL", "watched.example.com")}

	plan := PlanScopeSync(rows, incoming, SyncOptions{Now: syncNow, Complete: true, LaunchedAt: &launch})

	got := map[int64]PlannedUpgrade{}
	for _, u := range plan.Upgrades {
		got[u.ID] = u
	}
	if u := got[1]; u.AddedSource != AddedLaunch || !u.AddedAt.Equal(launch) {
		t.Errorf("undated row: %+v, want launch date", u)
	}
	if u := got[2]; u.AddedSource != AddedPlatform || !u.AddedAt.Equal(dated.CreatedAt) {
		t.Errorf("row with a platform date: %+v, want the platform date", u)
	}
	if _, upgraded := got[3]; upgraded {
		t.Errorf("an observed row must keep its observation time")
	}
}

// The plan is a pure function of its inputs: the order of the incoming listing must not
// change anything.
func TestPlanIsDeterministic(t *testing.T) {
	rows := []StoredScope{stored(1, item("URL", "a"), AddedBaseline, nil)}
	a := []ScopeItem{item("URL", "a"), item("URL", "z"), item("URL", "m"), item("Web", "q")}
	b := []ScopeItem{item("Web", "q"), item("URL", "m"), item("URL", "z"), item("URL", "a")}
	opts := SyncOptions{Now: syncNow, Complete: true}
	if !reflect.DeepEqual(PlanScopeSync(rows, a, opts), PlanScopeSync(rows, b, opts)) {
		t.Fatal("plan depends on incoming order")
	}
}

// Platforms occasionally change the case of an asset type label. That is the same asset.
func TestAssetTypeCaseDoesNotCreateANewAsset(t *testing.T) {
	rows := []StoredScope{stored(1, item("URL", "a.example.com"), AddedBaseline, nil)}
	plan := PlanScopeSync(rows, []ScopeItem{item("url", "a.example.com")}, SyncOptions{Now: syncNow, Complete: true})
	if len(plan.Inserts) != 0 || len(plan.Changes) != 0 {
		t.Fatalf("case change produced inserts=%v changes=%v", plan.Inserts, plan.Changes)
	}
}

func TestScopeBaselineSummary(t *testing.T) {
	items := []ScopeItem{item("URL", "a"), item("URL", "b"), item("CODE", "c")}
	items[1].EligibleForBounty = false
	sum := SummarizeScope(items)
	if sum.Total != 3 || sum.BountyEligible != 2 || sum.ByType["URL"] != 2 || sum.ByType["CODE"] != 1 {
		t.Fatalf("summary = %+v", sum)
	}
}

// ScopeChange.Key is serialized into history payloads. A NUL in it is written by
// encoding/json as \u0000, which PostgreSQL's jsonb refuses, so every scope event of
// that program used to be dropped.
func TestScopeKeyNeverContainsNul(t *testing.T) {
	it := item("URL", "a.example.com")
	if strings.ContainsRune(it.Key(), 0) {
		t.Fatalf("scope key contains NUL: %q", it.Key())
	}
	plan := PlanScopeSync([]StoredScope{stored(1, item("URL", "x"), AddedBaseline, nil)},
		[]ScopeItem{item("URL", "x"), it}, SyncOptions{Now: syncNow, Complete: true})
	for _, ev := range ScopeEvents(plan, nil) {
		raw, err := json.Marshal(ev.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), `\u0000`) {
			t.Fatalf("payload carries a NUL escape: %s", raw)
		}
	}
}

// A program announced after tracking began has no history to hide: its first scope read
// is a baseline for the change feed, but its assets are genuinely new, so anything the
// platform cannot date was watched appearing and is dated now.
func TestBaselineOfNewProgramObservesUndatedAssets(t *testing.T) {
	launch := syncNow.Add(-2 * time.Hour)
	dated := item("URL", "dated.example.com")
	dated.CreatedAt = syncNow.Add(-90 * time.Minute)
	plan := PlanScopeSync(nil, []ScopeItem{dated, item("URL", "undated.example.com")},
		SyncOptions{Now: syncNow, Baseline: true, ObserveUndated: true, Complete: true, LaunchedAt: &launch})

	if len(plan.Changes) != 0 {
		t.Fatalf("a baseline read must not list changes: %+v", plan.Changes)
	}
	d, _ := insertFor(plan, "dated.example.com")
	if d.AddedSource != AddedPlatform || !d.AddedAt.Equal(dated.CreatedAt) {
		t.Errorf("a platform date is more precise than anything else: %+v", d)
	}
	u, _ := insertFor(plan, "undated.example.com")
	if u.AddedSource != AddedLaunch || !u.AddedAt.Equal(launch) {
		t.Errorf("without a platform date the launch date applies: %+v", u)
	}

	noLaunch := PlanScopeSync(nil, []ScopeItem{item("URL", "undated.example.com")},
		SyncOptions{Now: syncNow, Baseline: true, ObserveUndated: true, Complete: true})
	n, _ := insertFor(noLaunch, "undated.example.com")
	if n.AddedSource != AddedObserved || !n.AddedAt.Equal(syncNow) {
		t.Errorf("with neither date the asset was watched appearing: %+v", n)
	}

	// The same read for a program that existed before tracking must stay unknown.
	old := PlanScopeSync(nil, []ScopeItem{item("URL", "undated.example.com")},
		SyncOptions{Now: syncNow, Baseline: true, Complete: true})
	if o, _ := insertFor(old, "undated.example.com"); o.AddedAt != nil || o.AddedSource != AddedBaseline {
		t.Errorf("a pre-existing program's undated asset must stay unknown: %+v", o)
	}
}

func TestScopeRefreshIntervalsFavourWhatCanBeHunted(t *testing.T) {
	cases := []struct {
		state  string
		bounty bool
		want   time.Duration
	}{
		{"open", true, HotRefresh},
		{"open", false, WarmRefresh},
		{"paused", true, ColdRefresh},
		{"closed", true, ColdRefresh},
		{"", true, ColdRefresh},
	}
	for _, c := range cases {
		if got := ScopeRefreshInterval(c.state, c.bounty); got != c.want {
			t.Errorf("ScopeRefreshInterval(%q, %v) = %v, want %v", c.state, c.bounty, got, c.want)
		}
	}
	if !(HotRefresh < WarmRefresh && WarmRefresh < ColdRefresh) {
		t.Fatalf("tiers must get slower: %v %v %v", HotRefresh, WarmRefresh, ColdRefresh)
	}
}
