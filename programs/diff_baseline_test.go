package programs

import (
	"testing"
	"time"
)

func kinds(events []ChangeEvent) map[string]ChangeEvent {
	out := map[string]ChangeEvent{}
	for _, ev := range events {
		out[ev.Kind] = ev
	}
	return out
}

func table(critical float64) BountyTable {
	return BountyTable{Rows: []BountyRow{{Severity: "critical", Amount: critical}, {Severity: "low", Amount: 100}}}
}

// The first time a program's policy is read it is a baseline, not an edit: the stored
// value was simply empty because it had never been fetched.
func TestFirstPolicyReadIsNotAnEdit(t *testing.T) {
	prev := PreviousState{
		Snapshot: &Snapshot{Handle: "acme", SubmissionState: "open"},
		Baseline: BaselineAspects{Policy: true},
	}
	events := DetectChanges(prev, Snapshot{Handle: "acme", SubmissionState: "open", Policy: "Be kind. No DoS."})
	if _, bad := kinds(events)[EventPolicyChanged]; bad {
		t.Fatalf("a first policy read was reported as an edit: %+v", events)
	}
}

func TestRealPolicyEditIsStillReported(t *testing.T) {
	prev := PreviousState{Snapshot: &Snapshot{Handle: "acme", SubmissionState: "open", Policy: "No DoS."}}
	events := DetectChanges(prev, Snapshot{Handle: "acme", SubmissionState: "open", Policy: "No DoS. No social engineering."})
	if _, ok := kinds(events)[EventPolicyChanged]; !ok {
		t.Fatalf("a real policy edit was lost: %+v", events)
	}
}

// A bounty table read for the first time, or one that could not be read this round, is
// no change. A real change carries the table before and after so the UI can show deltas.
func TestBountyBaselineAndPayload(t *testing.T) {
	first := DetectChanges(
		PreviousState{Snapshot: &Snapshot{Handle: "a", SubmissionState: "open"}, Baseline: BaselineAspects{Bounty: true}},
		Snapshot{Handle: "a", SubmissionState: "open", BountyTable: table(1000)})
	if _, bad := kinds(first)[EventBountyChanged]; bad {
		t.Fatalf("first bounty table read reported as a change: %+v", first)
	}

	changed := DetectChanges(
		PreviousState{Snapshot: &Snapshot{Handle: "a", SubmissionState: "open", BountyTable: table(1000)}},
		Snapshot{Handle: "a", SubmissionState: "open", BountyTable: table(2000)})
	ev, ok := kinds(changed)[EventBountyChanged]
	if !ok {
		t.Fatalf("a real bounty change was lost: %+v", changed)
	}
	before, okBefore := ev.Payload["before"].(BountyTable)
	after, okAfter := ev.Payload["table"].(BountyTable)
	if !okBefore || !okAfter || before.Rows[0].Amount != 1000 || after.Rows[0].Amount != 2000 {
		t.Fatalf("payload must carry the table before and after: %+v", ev.Payload)
	}
}

// Until a program's state has been read once, launch, pause and reopen are unknowable.
func TestStateBaselineSuppressesLifecycleEvents(t *testing.T) {
	launched := time.Date(2022, 2, 16, 0, 0, 0, 0, time.UTC)
	prev := PreviousState{
		Snapshot: &Snapshot{Handle: "a"},
		Baseline: BaselineAspects{State: true},
	}
	events := DetectChanges(prev, Snapshot{Handle: "a", SubmissionState: "paused", StartedAcceptingAt: &launched})
	if len(events) != 0 {
		t.Fatalf("unknown prior state produced events: %+v", events)
	}
}

func TestLaunchPauseReopenAreReportedOnceStateIsKnown(t *testing.T) {
	launched := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	launch := DetectChanges(
		PreviousState{Snapshot: &Snapshot{Handle: "a", SubmissionState: "paused"}, Now: launched.Add(2 * time.Hour)},
		Snapshot{Handle: "a", SubmissionState: "paused", StartedAcceptingAt: &launched})
	if _, ok := kinds(launch)[EventLaunched]; !ok {
		t.Fatalf("launch not reported: %+v", launch)
	}
	reopen := DetectChanges(
		PreviousState{Snapshot: &Snapshot{Handle: "a", SubmissionState: "closed"}},
		Snapshot{Handle: "a", SubmissionState: "open"})
	if _, ok := kinds(reopen)[EventReopened]; !ok {
		t.Fatalf("reopen not reported: %+v", reopen)
	}
}

// Scope changes are produced by the scope planner from confirmed reads; DetectChanges
// must not diff a stored list that was never baselined.
func TestScopeBaselineSuppressesScopeDiff(t *testing.T) {
	prev := PreviousState{
		Snapshot: &Snapshot{Handle: "a", SubmissionState: "open"},
		Scopes:   nil,
		Baseline: BaselineAspects{Scope: true},
	}
	events := DetectChanges(prev, Snapshot{Handle: "a", SubmissionState: "open", Scopes: []ScopeItem{item("URL", "a.example.com")}})
	if _, bad := kinds(events)[EventScopeChanged]; bad {
		t.Fatalf("baseline scope reported as changes: %+v", events)
	}
}

// A program found while its platform is being indexed for the first time is not a new
// program: it only anchors the history.
func TestFirstSeenDistinguishesBaselineFromNewProgram(t *testing.T) {
	snap := Snapshot{Platform: PlatformHackenProof, Handle: "acme", Name: "Acme"}

	base := DetectChanges(PreviousState{PlatformBaseline: true}, snap)
	if len(base) != 1 || base[0].Kind != EventFirstSeen || !base[0].Baseline {
		t.Fatalf("baseline discovery = %+v, want one baseline first_seen", base)
	}
	if base[0].Payload["baseline"] != true || base[0].Summary != "Tracking started" {
		t.Errorf("baseline first_seen wording/payload = %q %+v", base[0].Summary, base[0].Payload)
	}

	fresh := DetectChanges(PreviousState{}, snap)
	if len(fresh) != 1 || fresh[0].Baseline {
		t.Fatalf("new program discovery = %+v, want one NON-baseline first_seen", fresh)
	}
	if fresh[0].Payload["baseline"] != false || fresh[0].Summary != "New program discovered on HackenProof" {
		t.Errorf("new program first_seen wording/payload = %q %+v", fresh[0].Summary, fresh[0].Payload)
	}
}

func TestScopeEventsForBaselineAndChanges(t *testing.T) {
	items := []ScopeItem{item("URL", "a"), item("URL", "b"), item("CODE", "c")}
	base := ScopeEvents(PlanScopeSync(nil, items, SyncOptions{Now: syncNow, Baseline: true, Complete: true}), items)
	if len(base) != 1 || base[0].Kind != EventScopeBaselined || !base[0].Baseline {
		t.Fatalf("baseline events = %+v", base)
	}
	if base[0].Payload["total"] != 3 || base[0].Summary != "Scope baseline: 3 assets (3 bounty eligible)" {
		t.Errorf("baseline summary/payload = %q %+v", base[0].Summary, base[0].Payload)
	}

	rows := []StoredScope{stored(1, item("URL", "a"), AddedBaseline, nil)}
	plan := PlanScopeSync(rows, []ScopeItem{item("URL", "a"), item("URL", "new")}, SyncOptions{Now: syncNow, Complete: true})
	ev := ScopeEvents(plan, nil)
	if len(ev) != 1 || ev[0].Kind != EventScopeChanged || ev[0].Baseline {
		t.Fatalf("change events = %+v", ev)
	}
	if ev[0].Payload["added_count"] != 1 || ev[0].Summary != "Scope: 1 added" {
		t.Errorf("change summary/payload = %q %+v", ev[0].Summary, ev[0].Payload)
	}

	if got := ScopeEvents(PlanScopeSync(nil, nil, SyncOptions{Now: syncNow, Baseline: true, Complete: true}), nil); len(got) != 0 {
		t.Errorf("an empty baseline must not create an event: %+v", got)
	}
}

// "Launched" is only news when the launch is recent: a program that went live years ago
// is not an event just because this instance learned its launch date today.
func TestLaunchEventsOnlyForRecentLaunches(t *testing.T) {
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	old := now.AddDate(-2, 0, 0)
	recent := now.Add(-36 * time.Hour)

	prev := PreviousState{Snapshot: &Snapshot{Handle: "a", SubmissionState: "open"}, Now: now}
	if _, bad := kinds(DetectChanges(prev, Snapshot{Handle: "a", SubmissionState: "open", StartedAcceptingAt: &old}))[EventLaunched]; bad {
		t.Fatal("a launch date from two years ago is not a launch event")
	}
	ev, ok := kinds(DetectChanges(prev, Snapshot{Handle: "a", SubmissionState: "open", StartedAcceptingAt: &recent}))[EventLaunched]
	if !ok {
		t.Fatal("a launch inside the last week must be reported")
	}
	if ev.Payload["started_accepting_at"] != recent.Format(time.RFC3339) {
		t.Errorf("payload = %+v", ev.Payload)
	}
}
