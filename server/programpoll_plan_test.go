package server

import (
	"strings"
	"testing"
	"time"

	"obsidra/db"
	"obsidra/notify"
	"obsidra/programs"
)

var planNow = time.Date(2026, 11, 19, 14, 0, 0, 0, time.UTC)

func asset(assetType, id, severity string, bounty bool) programs.ScopeItem {
	return programs.ScopeItem{AssetType: assetType, Identifier: id, EligibleForBounty: bounty, EligibleForSubmission: true, MaxSeverity: severity}
}

func syncedAt(t time.Time) *time.Time { return &t }

func existingProgram(platform string) *db.BountyProgram {
	return &db.BountyProgram{
		ID: 7, Platform: platform, Handle: "acme", Name: "Acme", SubmissionState: "open", State: "open",
		OffersBounties: true, PolicyHash: "abc", Policy: "policy", ScopesSyncedAt: syncedAt(planNow.Add(-time.Hour)),
	}
}

func openSnap(platform string) programs.Snapshot {
	return programs.Snapshot{Platform: platform, Handle: "acme", Name: "Acme", SubmissionState: "open", State: "open",
		OffersBounties: true, Policy: "policy"}
}

func storedRow(id int64, a programs.ScopeItem, source string, added *time.Time) db.ProgramScopeRow {
	return db.ProgramScopeRow{ID: id, ProgramID: 7, AssetType: a.AssetType, Identifier: a.Identifier,
		EligibleForBounty: a.EligibleForBounty, EligibleForSubmission: a.EligibleForSubmission, MaxSeverity: a.MaxSeverity,
		AddedAt: added, AddedSource: source}
}

func notificationKinds(c db.ProgramPollCommit) []string {
	var out []string
	for _, n := range c.Notifications {
		out = append(out, n.Kind)
	}
	return out
}

func newsEvents(c db.ProgramPollCommit) []db.ProgramEventInput {
	var out []db.ProgramEventInput
	for _, e := range c.Events {
		if !e.Baseline {
			out = append(out, e)
		}
	}
	return out
}

// The very first complete read of a program that existed before tracking: its whole
// scope is a baseline. Nothing is news, nothing is alerted, but the history is anchored.
func TestPlanBaselineProgramProducesNoNewsAndNoAlerts(t *testing.T) {
	prev := &db.BountyProgram{ID: 7, Platform: programs.PlatformHackerOne, Handle: "acme", Name: "Acme", Baseline: true}
	snap := openSnap(programs.PlatformHackerOne)
	out := planProgramPoll(pollInput{
		Snap: snap, Round: programRound{ID: 7, Prev: prev, Baseline: true}, FetchScope: true,
		Scopes:        []programs.ScopeItem{asset("URL", "a.example.com", "high", true), asset("URL", "b.example.com", "low", false)},
		ScopeComplete: true, Now: planNow,
	})
	c := out.Commit
	if len(newsEvents(c)) != 0 {
		t.Fatalf("baseline read produced news: %+v", newsEvents(c))
	}
	if len(c.Notifications) != 0 {
		t.Fatalf("baseline read queued alerts: %v", notificationKinds(c))
	}
	if c.Plan == nil || !c.Plan.Baseline || len(c.Plan.Changes) != 0 {
		t.Fatalf("plan = %+v, want a baseline plan with no changes", c.Plan)
	}
	if !c.Update.ScopesSynced {
		t.Fatal("a non-empty baseline read must mark the scope synced")
	}
	var kinds []string
	for _, e := range c.Events {
		kinds = append(kinds, e.Kind)
	}
	if !containsAll(kinds, "first_seen", "scope_baselined") {
		t.Fatalf("events = %v, want the first_seen and scope_baselined anchors", kinds)
	}
	if c.Update.Changed {
		t.Fatal("a baseline read must not mark the program as changed")
	}
}

func containsAll(have []string, want ...string) bool {
	set := map[string]bool{}
	for _, h := range have {
		set[h] = true
	}
	for _, w := range want {
		if !set[w] {
			return false
		}
	}
	return true
}

// A real new asset on an open, paying program: observed, in the history, and alerted
// once with the asset named.
func TestPlanRealAssetAddIsNewsAndAlerts(t *testing.T) {
	prev := existingProgram(programs.PlatformHackenProof)
	known := asset("Web", "old.example.com", "high", true)
	fresh := asset("Smart contract", "0xabc", "critical", true)
	out := planProgramPoll(pollInput{
		Snap: openSnap(programs.PlatformHackenProof), Round: programRound{ID: 7, Prev: prev}, FetchScope: true,
		Scopes: []programs.ScopeItem{known, fresh}, ScopeComplete: true,
		Stored: []db.ProgramScopeRow{storedRow(1, known, "baseline", nil)}, Now: planNow,
	})
	c := out.Commit
	if len(c.Plan.Inserts) != 1 || c.Plan.Inserts[0].AddedSource != "observed" || !c.Plan.Inserts[0].AddedAt.Equal(planNow) {
		t.Fatalf("inserts = %+v", c.Plan.Inserts)
	}
	news := newsEvents(c)
	if len(news) != 1 || news[0].Kind != "scope_changed" {
		t.Fatalf("news = %+v", news)
	}
	if !c.Update.Changed {
		t.Fatal("a real change must mark the program as changed")
	}
	if kinds := notificationKinds(c); len(kinds) != 1 || kinds[0] != notify.EventProgramAssetsAdded {
		t.Fatalf("alerts = %v", kinds)
	}
	snapN := c.Notifications[0].Snapshot
	if snapN.AssetsAdded != 1 || len(snapN.ProgramAssets) != 1 || snapN.ProgramAssets[0].Identifier != "0xabc" ||
		snapN.Severity != "critical" || snapN.Platform != programs.PlatformHackenProof || snapN.ProgramID != 7 || !snapN.Bounty {
		t.Fatalf("alert snapshot = %+v", snapN)
	}
	if !strings.Contains(snapN.ProgramURL, "hackenproof.com/programs/acme") {
		t.Errorf("program url = %q", snapN.ProgramURL)
	}
	if c.Notifications[0].DedupeKey == "" {
		t.Error("alerts need a dedupe key")
	}
}

// New assets on a program that is not accepting reports are recorded but not alerted:
// nobody can hunt them yet.
func TestPlanNoAlertWhenProgramIsNotOpen(t *testing.T) {
	prev := existingProgram(programs.PlatformHackerOne)
	snap := openSnap(programs.PlatformHackerOne)
	snap.SubmissionState = "paused"
	out := planProgramPoll(pollInput{
		Snap: snap, Round: programRound{ID: 7, Prev: prev}, FetchScope: true,
		Scopes: []programs.ScopeItem{asset("URL", "new.example.com", "high", true)}, ScopeComplete: true,
		Stored: nil, Now: planNow,
	})
	if len(out.Commit.Notifications) != 0 {
		t.Fatalf("alerted for a paused program: %v", notificationKinds(out.Commit))
	}
	if len(newsEvents(out.Commit)) == 0 {
		t.Fatal("the change must still be recorded")
	}
}

// A truncated listing can neither prove a new asset nor an alert.
func TestPlanIncompleteListingNeverAlerts(t *testing.T) {
	prev := existingProgram(programs.PlatformHackerOne)
	out := planProgramPoll(pollInput{
		Snap: openSnap(programs.PlatformHackerOne), Round: programRound{ID: 7, Prev: prev}, FetchScope: true,
		Scopes: []programs.ScopeItem{asset("URL", "shifted.example.com", "high", true)}, ScopeComplete: false,
		Now: planNow,
	})
	if len(out.Commit.Notifications) != 0 || len(newsEvents(out.Commit)) != 0 {
		t.Fatalf("incomplete listing produced news or alerts: %+v", out.Commit)
	}
}

// A program announced after its platform was indexed: its first complete read is a
// baseline for the change feed, its assets count as new, and ONE program_new alert is
// sent instead of an alert per asset.
func TestPlanNewProgramAlertsOnceAndDatesAssets(t *testing.T) {
	prev := &db.BountyProgram{ID: 7, Platform: programs.PlatformHackerOne, Handle: "acme", Name: "Acme", Baseline: false}
	launch := planNow.Add(-3 * time.Hour)
	snap := openSnap(programs.PlatformHackerOne)
	snap.StartedAcceptingAt = &launch
	out := planProgramPoll(pollInput{
		Snap: snap, Round: programRound{ID: 7, Prev: prev, Created: true}, FetchScope: true,
		Scopes:        []programs.ScopeItem{asset("URL", "a.example.com", "high", true), asset("URL", "b.example.com", "low", true)},
		ScopeComplete: true, Now: planNow,
	})
	c := out.Commit
	if kinds := notificationKinds(c); len(kinds) != 1 || kinds[0] != notify.EventProgramNew {
		t.Fatalf("alerts = %v, want exactly one program_new", kinds)
	}
	if got := c.Notifications[0].Snapshot.AssetsAdded; got != 2 {
		t.Errorf("program_new lists %d assets, want 2", got)
	}
	for _, in := range c.Plan.Inserts {
		if in.AddedSource != "launch" || !in.AddedAt.Equal(launch) {
			t.Errorf("asset %s dated %v/%v, want the launch date", in.Item.Identifier, in.AddedSource, in.AddedAt)
		}
	}
	var first *db.ProgramEventInput
	for i := range c.Events {
		if c.Events[i].Kind == "first_seen" {
			first = &c.Events[i]
		}
	}
	if first == nil || first.Baseline || first.Dedupe != "first_seen" {
		t.Fatalf("first_seen event = %+v, want a news event with the constant dedupe key", first)
	}
}

// A baseline program never produces a program_new alert, whatever the platform says.
func TestPlanBaselineProgramNeverAnnouncesItself(t *testing.T) {
	prev := &db.BountyProgram{ID: 7, Platform: programs.PlatformHackerOne, Handle: "acme", Name: "Acme", Baseline: true}
	out := planProgramPoll(pollInput{
		Snap: openSnap(programs.PlatformHackerOne), Round: programRound{ID: 7, Prev: prev, Created: true, Baseline: true}, FetchScope: true,
		Scopes: []programs.ScopeItem{asset("URL", "a.example.com", "high", true)}, ScopeComplete: true, Now: planNow,
	})
	if len(out.Commit.Notifications) != 0 {
		t.Fatalf("a baseline program announced itself: %v", notificationKinds(out.Commit))
	}
}

// An existing program whose identity was stored but never fully read (an earlier round
// was interrupted) must be baselined on its first full read, not reported as having
// just edited its policy, bounty table and scope.
func TestPlanInterruptedProgramIsBaselinedNotReportedAsEdited(t *testing.T) {
	prev := &db.BountyProgram{ID: 7, Platform: programs.PlatformHackenProof, Handle: "acme", Name: "acme", Baseline: true}
	snap := openSnap(programs.PlatformHackenProof)
	snap.Policy = "Real policy text from the page."
	snap.BountyTable = programs.BountyTable{Rows: []programs.BountyRow{{Severity: "critical", Amount: 1000}}}
	launch := planNow.AddDate(-1, 0, 0)
	snap.StartedAcceptingAt = &launch
	out := planProgramPoll(pollInput{
		Snap: snap, Round: programRound{ID: 7, Prev: prev, Baseline: true}, FetchScope: true,
		Scopes: []programs.ScopeItem{asset("Web", "a.example.com", "high", true)}, ScopeComplete: true, Now: planNow,
	})
	if len(newsEvents(out.Commit)) != 0 {
		t.Fatalf("an unbaselined program reported its first read as news: %+v", newsEvents(out.Commit))
	}
	if len(out.Commit.Notifications) != 0 {
		t.Fatalf("alerts = %v", notificationKinds(out.Commit))
	}
}

// Reopening is news once the state is known; it alerts when the program is now open.
func TestPlanReopenedProgramAlerts(t *testing.T) {
	prev := existingProgram(programs.PlatformHackerOne)
	prev.SubmissionState = "paused"
	out := planProgramPoll(pollInput{Snap: openSnap(programs.PlatformHackerOne), Round: programRound{ID: 7, Prev: prev}, Now: planNow})
	if kinds := notificationKinds(out.Commit); len(kinds) != 1 || kinds[0] != notify.EventProgramReopened {
		t.Fatalf("alerts = %v, want program_reopened", kinds)
	}
	var found bool
	for _, e := range out.Commit.Events {
		found = found || e.Kind == "reopened"
	}
	if !found {
		t.Fatal("reopened event missing")
	}
}

// A listing-only round (no scope refresh) must never invent changes: the bounty table
// and stats are carried forward, not diffed against an empty read.
func TestPlanListingOnlyRoundCarriesBountyTableForward(t *testing.T) {
	prev := existingProgram(programs.PlatformHackerOne)
	prev.BountyTable = []byte(`{"rows":[{"severity":"critical","amount":1000}]}`)
	snap := openSnap(programs.PlatformHackerOne)
	carryForward(programs.PlatformHackerOne, &snap, prev, false)
	out := planProgramPoll(pollInput{Snap: snap, Round: programRound{ID: 7, Prev: prev}, Now: planNow})
	for _, e := range out.Commit.Events {
		if e.Kind == "bounty_changed" {
			t.Fatalf("a listing-only round reported a bounty change: %+v", e)
		}
	}
	if out.Commit.Plan != nil {
		t.Fatal("no scope read happened, so there is no scope plan")
	}
	if out.Commit.Update.ScopesSynced {
		t.Fatal("a listing-only round must not mark the scope synced")
	}
}

// HackenProof's sitemap listing knows only the slug; a listing-only round must keep
// everything learned from the page, never erase it.
func TestCarryForwardKeepsHackenProofPageFields(t *testing.T) {
	launch := planNow.AddDate(-1, 0, 0)
	prev := existingProgram(programs.PlatformHackenProof)
	prev.Name = "Acme Exchange"
	prev.StartedAcceptingAt = &launch
	snap := programs.Snapshot{Platform: programs.PlatformHackenProof, Handle: "acme", Name: "acme", OpenScope: true}
	carryForward(programs.PlatformHackenProof, &snap, prev, false)
	if snap.Name != "Acme Exchange" || snap.Policy != "policy" || snap.SubmissionState != "open" || !snap.OffersBounties ||
		snap.StartedAcceptingAt == nil || !snap.StartedAcceptingAt.Equal(launch) {
		t.Fatalf("carried snapshot = %+v", snap)
	}
}

// An empty first scope read is not trusted: it takes two to become a baseline, so a
// platform glitch cannot turn the real list on the next read into a flood of new assets.
func TestPlanEmptyFirstScopeReadNeedsConfirmation(t *testing.T) {
	prev := &db.BountyProgram{ID: 7, Platform: programs.PlatformHackerOne, Handle: "acme", Name: "Acme", Baseline: true}
	first := planProgramPoll(pollInput{Snap: openSnap(programs.PlatformHackerOne), Round: programRound{ID: 7, Prev: prev, Baseline: true},
		FetchScope: true, Scopes: nil, ScopeComplete: true, Now: planNow})
	if first.Commit.Update.ScopesSynced {
		t.Fatal("one empty read must not become the baseline")
	}
	if first.Commit.Update.ScopeEmptyReads == nil || *first.Commit.Update.ScopeEmptyReads != 1 {
		t.Fatalf("empty reads = %v, want 1", first.Commit.Update.ScopeEmptyReads)
	}
	if first.Commit.Plan != nil {
		t.Fatal("an unconfirmed empty read must not plan anything")
	}

	prev.ScopeEmptyReads = 1
	second := planProgramPoll(pollInput{Snap: openSnap(programs.PlatformHackerOne), Round: programRound{ID: 7, Prev: prev, Baseline: true},
		FetchScope: true, Scopes: nil, ScopeComplete: true, Now: planNow})
	if !second.Commit.Update.ScopesSynced {
		t.Fatal("a second consecutive empty read confirms an empty scope")
	}
	if second.Commit.Update.ScopeEmptyReads == nil || *second.Commit.Update.ScopeEmptyReads != 0 {
		t.Fatalf("empty reads must reset, got %v", second.Commit.Update.ScopeEmptyReads)
	}
}

// Re-reading an unchanged program writes no news and no alerts, and is idempotent.
func TestPlanUnchangedProgramIsQuiet(t *testing.T) {
	prev := existingProgram(programs.PlatformHackerOne)
	a := asset("URL", "a.example.com", "high", true)
	out := planProgramPoll(pollInput{
		Snap: openSnap(programs.PlatformHackerOne), Round: programRound{ID: 7, Prev: prev}, FetchScope: true,
		Scopes: []programs.ScopeItem{a}, ScopeComplete: true,
		Stored: []db.ProgramScopeRow{storedRow(1, a, "platform", syncedAt(planNow.AddDate(-1, 0, 0)))}, Now: planNow,
	})
	if len(out.Commit.Events) != 0 || len(out.Commit.Notifications) != 0 || out.Commit.Update.Changed {
		t.Fatalf("an unchanged program produced output: %+v", out.Commit)
	}
}

func TestBaselineAspectsByPlatform(t *testing.T) {
	synced := &db.BountyProgram{ScopesSyncedAt: syncedAt(planNow), PolicyHash: "h", SubmissionState: "open"}
	if got := baselineAspects(programs.PlatformHackerOne, synced); got != (programs.BaselineAspects{}) {
		t.Errorf("a fully read program has no baseline aspects, got %+v", got)
	}
	hp := &db.BountyProgram{PolicyHash: "h-of-empty", SubmissionState: ""}
	if got := baselineAspects(programs.PlatformHackenProof, hp); !got.Policy || !got.State || !got.Scope || !got.Bounty {
		t.Errorf("a sitemap-only HackenProof program has read nothing: %+v", got)
	}
	h1 := &db.BountyProgram{PolicyHash: "h", SubmissionState: "open"}
	got := baselineAspects(programs.PlatformHackerOne, h1)
	if got.Policy || got.State || !got.Scope || !got.Bounty {
		t.Errorf("HackerOne's listing already carries policy and state: %+v", got)
	}
	if got := baselineAspects(programs.PlatformHackerOne, nil); !got.Scope || !got.Policy {
		t.Errorf("nil program is all baseline: %+v", got)
	}
}

func TestMassDiscoveryIsTreatedAsBaseline(t *testing.T) {
	if massDiscovery(10, 990) {
		t.Error("ten new programs is a busy day, not a re-index")
	}
	if !massDiscovery(120, 990) {
		t.Error("a hundred and twenty new programs at once is a platform re-index, not launches")
	}
	if massDiscovery(0, 0) {
		t.Error("nothing discovered is not a mass discovery")
	}
}

func TestAlertAssetsAreRankedAndCapped(t *testing.T) {
	var items []programs.ScopeItem
	for i := 0; i < 40; i++ {
		items = append(items, asset("URL", "low"+strings.Repeat("x", i)+".example.com", "low", false))
	}
	items = append(items, asset("Code", "github.com/acme/core", "critical", true))
	snap := alertSnapshot(openSnap(programs.PlatformHackerOne), 7, items)
	if snap.AssetsAdded != 41 || len(snap.ProgramAssets) != notify.MaxProgramAssets {
		t.Fatalf("assets added %d listed %d", snap.AssetsAdded, len(snap.ProgramAssets))
	}
	if snap.ProgramAssets[0].Identifier != "github.com/acme/core" || snap.Severity != "critical" {
		t.Errorf("the critical bounty asset must lead: %+v severity %q", snap.ProgramAssets[0], snap.Severity)
	}
	if !strings.Contains(snap.ProgramURL, "hackerone.com/acme") {
		t.Errorf("program url = %q", snap.ProgramURL)
	}
}

// The public stats call (which carries the bounty table) runs daily, not on every scope
// read. A scope read that did not fetch a table must keep the stored one: an empty table
// means "not read", never "the program removed its rewards". Found by rehearsing a real
// round on a copy of the live data, where it produced 40 false bounty changes in 60 programs.
func TestPlanScopeReadWithoutFreshTableKeepsTheStoredOne(t *testing.T) {
	prev := existingProgram(programs.PlatformHackerOne)
	prev.BountyTable = []byte(`{"rows":[{"severity":"critical","amount":5000},{"severity":"low","amount":100}]}`)
	prev.Stats = []byte(`{"reports_received_90d":120}`)
	prev.StatsCapturedAt = syncedAt(planNow.Add(-2 * time.Hour))
	a := asset("URL", "a.example.com", "high", true)

	out := planProgramPoll(pollInput{
		Snap: openSnap(programs.PlatformHackerOne), Round: programRound{ID: 7, Prev: prev}, FetchScope: true,
		Scopes: []programs.ScopeItem{a}, ScopeComplete: true, StatsFetched: false,
		Stored: []db.ProgramScopeRow{storedRow(1, a, "platform", syncedAt(planNow.AddDate(-1, 0, 0)))}, Now: planNow,
	})
	for _, e := range out.Commit.Events {
		if e.Kind == "bounty_changed" {
			t.Fatalf("an unread bounty table was reported as removed: %+v", e)
		}
	}
	if len(out.Commit.Update.BountyTable) != 0 || len(out.Commit.Update.Stats) != 0 {
		t.Fatalf("nothing was fetched, so nothing may be rewritten: table=%q stats=%q", out.Commit.Update.BountyTable, out.Commit.Update.Stats)
	}
	if out.Commit.Update.Changed {
		t.Fatal("a quiet read must not mark the program as changed")
	}
}

// A table that was read and really differs is still a change, with both sides attached.
func TestPlanFreshBountyTableStillReportsRealChanges(t *testing.T) {
	prev := existingProgram(programs.PlatformHackerOne)
	prev.BountyTable = []byte(`{"rows":[{"severity":"critical","amount":5000}]}`)
	snap := openSnap(programs.PlatformHackerOne)
	snap.BountyTable = programs.BountyTable{Rows: []programs.BountyRow{{Severity: "critical", Amount: 8000}}}
	a := asset("URL", "a.example.com", "high", true)

	out := planProgramPoll(pollInput{
		Snap: snap, Round: programRound{ID: 7, Prev: prev}, FetchScope: true,
		Scopes: []programs.ScopeItem{a}, ScopeComplete: true, StatsFetched: true,
		Stored: []db.ProgramScopeRow{storedRow(1, a, "platform", syncedAt(planNow.AddDate(-1, 0, 0)))}, Now: planNow,
	})
	var found bool
	for _, e := range out.Commit.Events {
		found = found || e.Kind == "bounty_changed"
	}
	if !found {
		t.Fatalf("a real bounty change was lost: %+v", out.Commit.Events)
	}
	if len(out.Commit.Update.BountyTable) == 0 {
		t.Fatal("a freshly read table must be stored")
	}
}

// The fresh scope grade compares a program with its platform's typical program that HAS
// something new. Over every program the median is 0 whenever most have nothing new (the
// normal state once freshness is truthful), which disabled the relative grading and made
// every score read "platform median unknown".
func TestComputeBaselineMedianIgnoresProgramsWithNothingNew(t *testing.T) {
	row := func(fresh int, stats string) db.ProgramBoardRow {
		r := db.ProgramBoardRow{FreshScope: fresh}
		r.Stats = []byte(stats)
		return r
	}
	rows := []db.ProgramBoardRow{
		row(0, `{}`), row(0, `{}`), row(0, `{}`), row(0, `{}`), row(0, `{}`), row(0, `{}`),
		row(3, `{"average_bounty_upper":1000}`), row(5, `{"average_bounty_upper":3000}`), row(9, `{}`),
	}
	got := computeBaseline(rows)
	if got.medianFresh != 5 {
		t.Errorf("median fresh scope = %v, want 5 (the middle of 3, 5 and 9)", got.medianFresh)
	}
	if got.medianBounty != 2000 {
		t.Errorf("median bounty = %v, want 2000", got.medianBounty)
	}
	if empty := computeBaseline([]db.ProgramBoardRow{row(0, `{}`), row(0, `{}`)}); empty.medianFresh != 0 {
		t.Errorf("with nothing new anywhere the median is 0 (unknown), got %v", empty.medianFresh)
	}
}

// Bugcrowd's listing carries no policy and no submission state: both arrive with
// the brief document read. Until that read they are baselines, never changes.
func TestBaselineAspectsBugcrowd(t *testing.T) {
	synced := &db.BountyProgram{ID: 7, Platform: programs.PlatformBugcrowd, Handle: "acme",
		ScopesSyncedAt: syncedAt(planNow.Add(-time.Hour))}
	if got, want := baselineAspects(programs.PlatformBugcrowd, synced),
		(programs.BaselineAspects{Scope: false, Policy: false, Bounty: false, State: false}); got != want {
		t.Fatalf("synced aspects = %+v, want %+v", got, want)
	}
	never := &db.BountyProgram{ID: 7, Platform: programs.PlatformBugcrowd, Handle: "acme"}
	if got, want := baselineAspects(programs.PlatformBugcrowd, never),
		(programs.BaselineAspects{Scope: true, Policy: true, Bounty: true, State: true}); got != want {
		t.Fatalf("never-synced aspects = %+v, want %+v", got, want)
	}
}

// A listing-only round must not wipe the document fields it did not read.
func TestCarryForwardBugcrowdKeepsDocumentFields(t *testing.T) {
	started := planNow.AddDate(-1, 0, 0)
	prev := &db.BountyProgram{
		ID: 7, Platform: programs.PlatformBugcrowd, Handle: "acme", Name: "Acme",
		Policy: "stored policy", PolicyHash: "hash", SubmissionState: "paused", State: "open",
		OpenScope: true, StartedAcceptingAt: &started, ScopesSyncedAt: syncedAt(planNow.Add(-time.Hour)),
	}
	snap := programs.Snapshot{Platform: programs.PlatformBugcrowd, Handle: "acme", State: "open"}
	carryForward(programs.PlatformBugcrowd, &snap, prev, false)
	if snap.Name != "Acme" {
		t.Fatalf("name = %q, want the stored name", snap.Name)
	}
	if snap.Policy != "stored policy" || snap.Policy == "" {
		t.Fatalf("policy = %q, want the stored policy", snap.Policy)
	}
	if snap.SubmissionState != "paused" {
		t.Fatalf("submission state = %q, want paused", snap.SubmissionState)
	}
	if !snap.OpenScope {
		t.Fatal("open scope = false, want the stored true")
	}
	if snap.StartedAcceptingAt == nil || !snap.StartedAcceptingAt.Equal(started) {
		t.Fatalf("started accepting = %v, want %v", snap.StartedAcceptingAt, started)
	}
}

func TestProgramPublicURLBugcrowd(t *testing.T) {
	if got := programPublicURL(programs.PlatformBugcrowd, "acme"); got != "https://bugcrowd.com/engagements/acme" {
		t.Fatalf("programPublicURL = %q", got)
	}
}
