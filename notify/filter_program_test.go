package notify

import (
	"encoding/json"
	"strings"
	"testing"
)

// This file covers how channel filters treat bounty program events. They are opt-in like
// status changes, and the finding-only conditions (task, asset, vulnerability class) must
// not apply to them, otherwise an opted-in channel with any of those set would silently
// receive no program alert at all.

var programKinds = []string{EventProgramAssetsAdded, EventProgramNew, EventProgramReopened}

func programSnap(kind, platform string, bounty bool, severity string) Snapshot {
	return Snapshot{Kind: kind, ProgramID: 7, Platform: platform, Bounty: bounty, Severity: severity}
}

func TestIsProgramEvent(t *testing.T) {
	for _, kind := range programKinds {
		if !IsProgramEvent(kind) {
			t.Errorf("%q should be a program event", kind)
		}
	}
	for _, kind := range []string{EventFindingCreated, EventFindingStatusChanged, "", "program", "unknown_kind"} {
		if IsProgramEvent(kind) {
			t.Errorf("%q must not be a program event", kind)
		}
	}
}

func TestMatchProgramEventsRequireOptIn(t *testing.T) {
	for _, kind := range programKinds {
		snap := programSnap(kind, PlatformHackerOne, true, "high")
		if Match(Filter{}, snap) {
			t.Errorf("%s reached a channel that never opted in", kind)
		}
		// Neither a severity gate nor the status-change opt-in is an opt-in to program alerts.
		if Match(Filter{MinSeverity: "low", OnStatusChange: true}, snap) {
			t.Errorf("%s reached a channel that only opted in to status changes", kind)
		}
		if !Match(Filter{OnProgramEvents: true}, snap) {
			t.Errorf("%s should reach an opted-in channel", kind)
		}
	}
}

func TestMatchProgramPlatformFilter(t *testing.T) {
	cases := []struct {
		name      string
		platforms []string
		platform  string
		want      bool
	}{
		{"empty list means every platform", nil, PlatformHackenProof, true},
		{"listed platform matches", []string{PlatformHackerOne}, PlatformHackerOne, true},
		{"unlisted platform is dropped", []string{PlatformHackerOne}, PlatformHackenProof, false},
		{"any of several", []string{PlatformHackerOne, PlatformHackenProof}, PlatformHackenProof, true},
		{"case and padding are ignored", []string{" HackerOne "}, PlatformHackerOne, true},
		{"bugcrowd is listed", []string{PlatformBugcrowd}, PlatformBugcrowd, true},
		{"bugcrowd does not stand in for hackerone", []string{PlatformHackerOne}, PlatformBugcrowd, false},
		{"blank entries restrict nothing", []string{"", "  "}, PlatformHackenProof, true},
		{"a snapshot without a platform cannot satisfy a restriction", []string{PlatformHackerOne}, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := Filter{OnProgramEvents: true, ProgramPlatforms: tc.platforms}
			for _, kind := range programKinds {
				if got := Match(f, programSnap(kind, tc.platform, true, "high")); got != tc.want {
					t.Errorf("%s: want %v, got %v", kind, tc.want, got)
				}
			}
		})
	}
}

func TestMatchProgramBountyOnly(t *testing.T) {
	cases := []struct {
		name       string
		bountyOnly bool
		bounty     bool
		want       bool
	}{
		{"bounty-only drops a program without bounty", true, false, false},
		{"bounty-only keeps a paying program", true, true, true},
		{"without the switch a program without bounty passes", false, false, true},
		{"without the switch a paying program passes", false, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := Filter{OnProgramEvents: true, ProgramBountyOnly: tc.bountyOnly}
			for _, kind := range programKinds {
				if got := Match(f, programSnap(kind, PlatformHackerOne, tc.bounty, "high")); got != tc.want {
					t.Errorf("%s: want %v, got %v", kind, tc.want, got)
				}
			}
		})
	}
}

func TestMatchProgramMinSeverity(t *testing.T) {
	cases := []struct {
		min  string
		sev  string
		want bool
	}{
		{"", "low", true},
		{"high", "critical", true},
		{"high", "high", true},
		{"high", "medium", false},
		{"critical", "high", false},
		// An alert with no known severity is unrated, not low: a gate must not eat it.
		{"high", "", true},
		{"critical", "", true},
		{"", "", true},
	}
	for _, tc := range cases {
		f := Filter{OnProgramEvents: true, MinSeverity: tc.min}
		if got := Match(f, programSnap(EventProgramAssetsAdded, PlatformHackerOne, true, tc.sev)); got != tc.want {
			t.Errorf("min=%q sev=%q: want %v, got %v", tc.min, tc.sev, tc.want, got)
		}
	}
	// The same empty severity on a finding stays rejected (unchanged behavior).
	if Match(Filter{MinSeverity: "low"}, Snapshot{Kind: EventFindingCreated}) {
		t.Error("an unrated finding must still fail a severity gate")
	}
}

func TestMatchProgramIgnoresFindingScope(t *testing.T) {
	// A program snapshot has no task, assets or vulnerability class, so every one of these
	// conditions would exclude it if it were applied.
	f := Filter{
		OnProgramEvents:  true,
		TaskIDs:          []int64{7},
		AssetIDs:         []int64{10},
		VulnClassInclude: []string{"SQL"},
		VulnClassExclude: []string{"program"},
	}
	for _, kind := range programKinds {
		if !Match(f, programSnap(kind, PlatformHackerOne, true, "high")) {
			t.Errorf("%s was excluded by a finding-only condition", kind)
		}
	}
}

func TestMatchFindingEventsIgnoreProgramFields(t *testing.T) {
	// A filter tuned for program alerts must not change which findings a channel gets.
	f := Filter{OnStatusChange: true, ProgramPlatforms: []string{PlatformHackerOne}, ProgramBountyOnly: true}
	created := Snapshot{Kind: EventFindingCreated, Severity: "high", VulnClass: "XSS"}
	changed := Snapshot{Kind: EventFindingStatusChanged, Severity: "high", FromStatus: "pending", ToStatus: "fixed"}
	for _, snap := range []Snapshot{created, changed} {
		if !Match(f, snap) {
			t.Errorf("%s was affected by program-only filter fields", snap.Kind)
		}
		// Program fields that leaked into a finding snapshot must not matter either.
		snap.Platform, snap.Bounty = PlatformHackenProof, false
		if !Match(f, snap) {
			t.Errorf("%s was affected by program fields on its snapshot", snap.Kind)
		}
	}
	// And the opt-in does not make a finding match what it otherwise would not.
	if Match(Filter{OnProgramEvents: true, MinSeverity: "critical"}, created) {
		t.Error("on_program_events must not loosen the severity gate for findings")
	}
}

func TestFilterProgramFieldsJSON(t *testing.T) {
	f := ParseFilter([]byte(`{"on_program_events":true,"program_platforms":["hackerone"],"program_bounty_only":true}`))
	if !f.OnProgramEvents || !f.ProgramBountyOnly || len(f.ProgramPlatforms) != 1 || f.ProgramPlatforms[0] != PlatformHackerOne {
		t.Fatalf("program fields were not parsed: %+v", f)
	}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"on_program_events":true`, `"program_platforms":["hackerone"]`, `"program_bounty_only":true`} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("serialized filter is missing %s: %s", key, raw)
		}
	}
	// A filter saved before this feature has none of the fields and must keep meaning
	// "no program alerts".
	if old := ParseFilter([]byte(`{"min_severity":"high"}`)); Match(old, programSnap(EventProgramNew, PlatformHackerOne, true, "high")) {
		t.Error("a filter without the program fields must not receive program alerts")
	}
}

func TestFilterValidateProgramPlatforms(t *testing.T) {
	for _, ok := range [][]string{nil, {}, {PlatformHackerOne}, {PlatformHackerOne, PlatformHackenProof}, {PlatformBugcrowd}, {" HackenProof "}} {
		if err := (Filter{ProgramPlatforms: ok}).Validate(); err != nil {
			t.Errorf("%q should be valid: %v", ok, err)
		}
	}
	cases := []struct {
		platforms []string
		wrong     string
	}{
		{[]string{"inspectiv"}, "inspectiv"},
		{[]string{PlatformHackerOne, "intigriti"}, "intigriti"},
		{[]string{""}, `""`},
	}
	for _, tc := range cases {
		err := (Filter{ProgramPlatforms: tc.platforms}).Validate()
		if err == nil {
			t.Errorf("%q should be rejected", tc.platforms)
			continue
		}
		if !strings.Contains(err.Error(), tc.wrong) {
			t.Errorf("the error should name the wrong value %s, got %q", tc.wrong, err.Error())
		}
		if !strings.Contains(err.Error(), PlatformHackerOne) || !strings.Contains(err.Error(), PlatformHackenProof) {
			t.Errorf("the error should list the allowed platforms, got %q", err.Error())
		}
	}
	// Validation does not depend on the opt-in: a typo saved while the switch is off would
	// otherwise surface only when someone turns it on.
	if err := (Filter{OnProgramEvents: false, ProgramPlatforms: []string{"nope"}}).Validate(); err == nil {
		t.Error("an unknown platform must be rejected even while program alerts are off")
	}
}
