package agent

import (
	"strings"
	"testing"

	"obsidra/db"
)

func pct(v float64) *float64 { return &v }

// Completion ends all hunting, so the gate has to be strict where it can be certain and
// silent where it cannot. These cases pin exactly that line.
func TestProofGateVerdict(t *testing.T) {
	covered := &db.Coverage{Enabled: true, Denominator: 100, Tested: 90, Pct: pct(90)}
	case_ := []struct {
		name       string
		goalClass  string
		evKind     string
		findStatus string
		cov        *db.Coverage
		minPct     float64
		wantIssue  string // substring that must appear; empty means the proof is accepted
	}{
		{"fact proves a class-less goal", "", db.KindFact, "", nil, 0, ""},
		{"confirmed finding proves a class goal", "rce", db.KindFinding, db.FindingConfirmed, nil, 0, ""},
		{"pending finding cannot prove", "rce", db.KindFinding, db.FindingPending, nil, 0, "pending"},
		{"fact cannot prove a class goal", "rce", db.KindFact, "", nil, 0, "needs a confirmed finding"},
		{"rejected finding cannot prove", "idor", db.KindFinding, db.FindingFalsePositive, nil, 0, "cannot prove a goal"},
		{"quarantined finding cannot prove", "", db.KindFinding, db.FindingQuarantined, nil, 0, "cannot prove a goal"},
		{"coverage met", "", db.KindFact, "", covered, 80, ""},
		{"coverage short", "", db.KindFact, "", covered, 95, "below the 95.0%"},
		{"coverage unknown stays silent", "", db.KindFact, "", &db.Coverage{Enabled: true, Denominator: 0, Tested: 0, Pct: nil}, 50, ""},
		{"no coverage view and quota set stays silent", "", db.KindFact, "", nil, 50, ""},
	}
	for _, c := range case_ {
		got := proofGateVerdict(c.goalClass, c.evKind, c.findStatus, c.cov, c.minPct)
		if c.wantIssue == "" {
			if got != "" {
				t.Errorf("%s: expected acceptance, got %q", c.name, got)
			}
			continue
		}
		if !strings.Contains(got, c.wantIssue) {
			t.Errorf("%s: issue %q must contain %q", c.name, got, c.wantIssue)
		}
	}
}

// A gate message has to tell the model what to do instead, not just refuse.
func TestProofGateMessagesAreActionable(t *testing.T) {
	for _, issue := range []string{
		proofGateVerdict("sql injection", db.KindFact, "", nil, 0),
		proofGateVerdict("", db.KindFinding, db.FindingQuarantined, nil, 0),
		proofGateVerdict("", db.KindFact, "", &db.Coverage{Denominator: 10, Tested: 1, Pct: pct(10)}, 90),
	} {
		if !strings.Contains(issue, "record") && !strings.Contains(issue, "test") && !strings.Contains(issue, "operator") {
			t.Errorf("issue %q must suggest a next step", issue)
		}
	}
}
