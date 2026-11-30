package db

import (
	"context"
	"strings"
	"testing"
)

// goalProofStore opens a database dedicated to the goal-proof tests.
func goalProofStore(t *testing.T) *ExplorationStore {
	t.Helper()
	d := openScratchDB(t, "_goalproof_it")
	expID, err := d.CreateExploration("proof test", "prove the target with evidence")
	if err != nil {
		t.Fatalf("create exploration: %v", err)
	}
	return d.Exploration(expID)
}

func addGoal(t *testing.T, s *ExplorationStore, text string) int64 {
	t.Helper()
	id, err := s.AddNode(KindGoal, map[string]any{"text": text}, 0, "open", "planner", nil)
	if err != nil {
		t.Fatalf("add goal: %v", err)
	}
	return id
}

func addEvidence(t *testing.T, s *ExplorationStore, kind string, payload map[string]any) int64 {
	t.Helper()
	id, err := s.AddNode(kind, payload, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatalf("add evidence: %v", err)
	}
	return id
}

// TestGoalProofRecordsAndVerifies: a completion claim carries a digest of the
// goal and the evidence as they were when it was made, and verification detects
// a later change to either.
func TestGoalProofRecordsAndVerifies(t *testing.T) {
	s := goalProofStore(t)
	ctx := context.Background()
	goalID := addGoal(t, s, "read another user's profile")
	evidenceID := addEvidence(t, s, KindFinding, map[string]any{"name": "IDOR", "severity": "high"})

	proof, err := s.RecordGoalProof(ctx, goalID, evidenceID, "the second user reads the first user's data", "mainagent")
	if err != nil {
		t.Fatalf("RecordGoalProof: %v", err)
	}
	if proof.ID == 0 || proof.GoalNodeID != goalID || proof.EvidenceNodeID != evidenceID {
		t.Fatalf("proof = %+v", proof)
	}
	if proof.GoalDigest == "" || proof.EvidenceDigest == "" || proof.Reason == "" || proof.Actor != "mainagent" {
		t.Fatalf("proof is missing its audit fields: %+v", proof)
	}

	list, err := s.GoalProofs(ctx, goalID)
	if err != nil || len(list) != 1 || list[0].ID != proof.ID {
		t.Fatalf("GoalProofs = (%+v, %v)", list, err)
	}

	ok, detail, err := s.VerifyGoalProof(ctx, proof.ID)
	if err != nil || !ok || detail != "" {
		t.Fatalf("VerifyGoalProof = (%v, %q, %v)", ok, detail, err)
	}

	// Reformatting the goal payload without changing its content must not break
	// verification: the digest is canonical.
	if _, err := s.db.Exec(`UPDATE exploration_nodes SET payload=$2 WHERE id=$1`,
		goalID, `{"text":"read another user's profile"}`); err != nil {
		t.Fatal(err)
	}
	if ok, detail, err := s.VerifyGoalProof(ctx, proof.ID); err != nil || !ok {
		t.Fatalf("reformatted payload broke verification: (%v, %q, %v)", ok, detail, err)
	}

	// Changing the evidence content must be detected.
	if _, err := s.db.Exec(`UPDATE exploration_nodes SET payload=$2 WHERE id=$1`,
		evidenceID, `{"name":"IDOR","severity":"low"}`); err != nil {
		t.Fatal(err)
	}
	ok, detail, err = s.VerifyGoalProof(ctx, proof.ID)
	if err != nil || ok {
		t.Fatalf("tampered evidence still verifies: (%v, %q, %v)", ok, detail, err)
	}
	if !strings.Contains(strings.ToLower(detail), "evidence") {
		t.Fatalf("mismatch detail does not name the evidence: %q", detail)
	}
}

// TestGoalProofRequiresGoalAndEvidence keeps proof records from being meaningless
// links: only a goal can be proven and only a fact or finding can prove it.
func TestGoalProofRequiresGoalAndEvidence(t *testing.T) {
	s := goalProofStore(t)
	ctx := context.Background()
	goalID := addGoal(t, s, "some goal")
	evidenceID := addEvidence(t, s, KindFact, map[string]any{"text": "a supporting fact"})
	if _, err := s.RecordGoalProof(ctx, evidenceID, goalID, "reversed", "mainagent"); err == nil {
		t.Fatal("a finding accepted as the goal")
	}
	if _, err := s.RecordGoalProof(ctx, goalID, goalID, "self", "mainagent"); err == nil {
		t.Fatal("a goal accepted as its own evidence")
	}
	if _, err := s.RecordGoalProof(ctx, goalID, evidenceID, "fact proves goal", "mainagent"); err != nil {
		t.Fatalf("manual fact proof rejected: %v", err)
	}
}

// TestGoalProofMissingNodesAreRejected: linking nodes from another task must not
// silently create a proof.
func TestGoalProofMissingNodesAreRejected(t *testing.T) {
	s := goalProofStore(t)
	ctx := context.Background()
	goalID := addGoal(t, s, "goal")
	other, err := s.db.CreateExploration("other", "other goal")
	if err != nil {
		t.Fatal(err)
	}
	otherStore := s.db.Exploration(other)
	foreignEvidence := addEvidence(t, otherStore, KindFinding, map[string]any{"name": "foreign"})
	if _, err := s.RecordGoalProof(ctx, goalID, foreignEvidence, "cross-task proof", "mainagent"); err == nil {
		t.Fatal("a proof was recorded across tasks")
	}
}
