package server

import (
	"testing"

	"obsidra/db"
)

// TestFindingDTOExposesTriageReason: the task findings tab must receive the triage
// explanation and duplicate link, otherwise duplicates and needs_evidence rows show
// only a status badge with no reason.
func TestFindingDTOExposesTriageReason(t *testing.T) {
	node := &db.Node{ID: 42}
	meta := map[int64]db.FindingMeta{
		42: {
			ID: 7, Status: db.FindingDuplicate,
			AcceptanceReason: "same endpoint, same root cause as canonical finding 9",
			DuplicateOf:      9, DuplicateName: "Canonical SSRF report",
			Verification: "verified", VerificationNote: "POE L4",
		},
	}
	out := findingDTOsForTask(&Task{ID: "496"}, []*db.Node{node}, meta, nil)
	if len(out) != 1 {
		t.Fatalf("dtos = %d", len(out))
	}
	d := out[0]
	if d.Status != db.FindingDuplicate {
		t.Fatalf("status = %q", d.Status)
	}
	if d.AcceptanceReason == "" || d.DuplicateOf != "9" || d.DuplicateName != "Canonical SSRF report" {
		t.Fatalf("duplicate explanation missing: %+v", d)
	}
	if d.Verification != "verified" || d.VerificationNote != "POE L4" {
		t.Fatalf("verification context missing: %+v", d)
	}
}
