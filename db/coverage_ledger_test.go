package db

import (
	"strings"
	"testing"
)

// TestBuildCoverageLedgerGapsAndUnexamined: an absent finding never closes a risk
// class. A mandatory class with no entry is unexamined; a no_issue_found without
// evidence is a gap; ruled_out without reason is a gap.
func TestBuildCoverageLedgerGapsAndUnexamined(t *testing.T) {
	entries := []CoverageEntry{
		{Surface: "https://a.test/api", RiskArea: "sqli", Outcome: OutcomeNoIssueFound, Evidence: ""},
		{Surface: "https://a.test/api", RiskArea: "xss", Outcome: OutcomeRuledOut, Reason: ""},
		{Surface: "https://a.test/api", RiskArea: "idor", Outcome: OutcomeNeedsFollowUp},
		{Surface: "https://a.test/api", RiskArea: "SSRF", Outcome: OutcomeNoIssueFound, Evidence: "probed 12 hosts, all public egress"},
	}
	l := BuildCoverageLedger(entries, []string{"idor", "sqli", "xss", "ssrf", "rce"}, CoverageCompleteness{Complete: true, State: "complete"})
	if len(l.Unexamined) != 1 || l.Unexamined[0] != "rce" {
		t.Fatalf("unexamined = %v, want [rce] (note ssrf is case-folded)", l.Unexamined)
	}
	var kinds []string
	for _, g := range l.Gaps {
		kinds = append(kinds, g.Kind)
	}
	joined := strings.Join(kinds, ",")
	for _, want := range []string{GapUnrecordedRiskClass, GapMissingEvidence, GapMissingReason, GapNeedsFollowUp} {
		if !strings.Contains(joined, want) {
			t.Fatalf("gaps %v missing %s", kinds, want)
		}
	}
	// The central invariant (unrecorded mandatory class) is listed first.
	if l.Gaps[0].Kind != GapUnrecordedRiskClass {
		t.Fatalf("first gap = %s, want %s", l.Gaps[0].Kind, GapUnrecordedRiskClass)
	}
}

// TestCoverageCompletenessForMapsEndStates: only a run that reached done on its own
// is a complete scan.
func TestCoverageCompletenessForMapsEndStates(t *testing.T) {
	for _, tc := range []struct {
		status                             string
		paused, budget, pastDeadline, want bool
		wantState                          string
	}{
		{"done", false, false, false, true, "complete"},
		{"done", false, true, false, false, "budget"},
		{"done", false, false, true, false, "timeout"},
		{"timeout", false, false, false, false, "timeout"},
		{"failed", false, false, false, false, "aborted"},
		{"created", true, false, false, false, "paused"},
		{"created", false, false, false, false, "in_progress"},
	} {
		got := CoverageCompletenessFor(tc.status, tc.paused, tc.budget, tc.pastDeadline)
		if got.Complete != tc.want || got.State != tc.wantState {
			t.Fatalf("%s paused=%v budget=%v deadline=%v -> %+v, want complete=%v state=%s", tc.status, tc.paused, tc.budget, tc.pastDeadline, got, tc.want, tc.wantState)
		}
		if strings.TrimSpace(got.Caveat) == "" {
			t.Fatalf("%s: completeness caveat must never be empty", tc.status)
		}
	}
}

// TestCoverageEntryValidationRejectsBadOutcomeAndLongFields: agent-reported fields
// reach the planner prompt and the report, so they are normalised and bounded.
func TestCoverageEntryValidationRejectsBadOutcomeAndLongFields(t *testing.T) {
	if _, err := normalizeCoverageEntry(CoverageEntry{Surface: "s", RiskArea: "r", Outcome: "maybe"}); err == nil {
		t.Fatal("an invalid outcome must be refused")
	}
	long := CoverageEntry{Surface: strings.Repeat("a", maxCoverageSurface+1), RiskArea: "r", Outcome: OutcomeReported}
	if _, err := normalizeCoverageEntry(long); err == nil {
		t.Fatal("an over-long surface must be refused, not truncated")
	}
	ok, err := normalizeCoverageEntry(CoverageEntry{Surface: "https://a.test\n/api", RiskArea: " SQLi ", Outcome: OutcomeReported})
	if err != nil {
		t.Fatalf("valid entry refused: %v", err)
	}
	if strings.ContainsAny(ok.Surface, "\n\r") || ok.RiskArea != "sqli" {
		t.Fatalf("fields not normalised: %+v", ok)
	}
}
