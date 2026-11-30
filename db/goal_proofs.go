package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// GoalProof is one committed completion claim: this goal was judged met because
// this evidence proved it, with digests of both payloads as they were at the
// moment of the claim. A later edit to either payload no longer verifies.
type GoalProof struct {
	ID             int64     `json:"id,string"`
	ExplorationID  int64     `json:"exploration_id,string"`
	GoalNodeID     int64     `json:"goal_node_id,string"`
	EvidenceNodeID int64     `json:"evidence_node_id,string"`
	GoalDigest     string    `json:"goal_digest"`
	EvidenceDigest string    `json:"evidence_digest"`
	Reason         string    `json:"reason"`
	Actor          string    `json:"actor"`
	CreatedAt      time.Time `json:"created_at"`
}

var (
	ErrGoalProofInvalid  = errors.New("a goal proof needs a goal node and a fact or finding node from this task")
	ErrGoalProofNotFound = errors.New("goal proof not found")
)

// canonicalPayloadDigest hashes the JSON document with object keys sorted, so
// reformatting a payload does not change its digest while any content change
// does.
func canonicalPayloadDigest(raw json.RawMessage) (string, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", err
	}
	canonical, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// RecordGoalProof persists a completion claim for one goal. The evidence must be
// a fact or finding node of the same task, which keeps a proof from pointing at
// another engagement.
func (s *ExplorationStore) RecordGoalProof(ctx context.Context, goalID, evidenceID int64, reason, actor string) (*GoalProof, error) {
	goal, err := s.GetNode(goalID)
	if err != nil {
		return nil, err
	}
	evidence, err := s.GetNode(evidenceID)
	if err != nil {
		return nil, err
	}
	if goal == nil || goal.Kind != KindGoal || evidence == nil ||
		(evidence.Kind != KindFact && evidence.Kind != KindFinding) {
		return nil, ErrGoalProofInvalid
	}
	goalDigest, err := canonicalPayloadDigest(goal.Payload)
	if err != nil {
		return nil, fmt.Errorf("digest goal: %w", err)
	}
	evidenceDigest, err := canonicalPayloadDigest(evidence.Payload)
	if err != nil {
		return nil, fmt.Errorf("digest evidence: %w", err)
	}
	proof := &GoalProof{
		ExplorationID: s.expID, GoalNodeID: goalID, EvidenceNodeID: evidenceID,
		GoalDigest: goalDigest, EvidenceDigest: evidenceDigest, Reason: reason, Actor: actor,
	}
	if err := s.db.QueryRowContext(ctx, `
INSERT INTO goal_proofs(exploration_id, goal_node_id, evidence_node_id, goal_digest, evidence_digest, reason, actor)
VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, created_at`,
		proof.ExplorationID, proof.GoalNodeID, proof.EvidenceNodeID, proof.GoalDigest, proof.EvidenceDigest,
		proof.Reason, proof.Actor).Scan(&proof.ID, &proof.CreatedAt); err != nil {
		return nil, err
	}
	return proof, nil
}

const goalProofCols = `id, exploration_id, goal_node_id, evidence_node_id, goal_digest, evidence_digest, reason, actor, created_at`

func scanGoalProof(sc interface{ Scan(...any) error }) (*GoalProof, error) {
	var p GoalProof
	if err := sc.Scan(&p.ID, &p.ExplorationID, &p.GoalNodeID, &p.EvidenceNodeID,
		&p.GoalDigest, &p.EvidenceDigest, &p.Reason, &p.Actor, &p.CreatedAt); err != nil {
		return nil, err
	}
	return &p, nil
}

// GoalProofs lists the proofs recorded for one goal of this task, newest first.
func (s *ExplorationStore) GoalProofs(ctx context.Context, goalID int64) ([]*GoalProof, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+goalProofCols+` FROM goal_proofs
WHERE exploration_id=$1 AND goal_node_id=$2 ORDER BY id DESC`, s.expID, goalID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*GoalProof
	for rows.Next() {
		p, err := scanGoalProof(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// VerifyGoalProof recomputes the digests of the goal and evidence payloads and
// reports whether the claim still matches them. A changed or deleted node yields
// ok=false with a detail naming the side that no longer matches.
func (s *ExplorationStore) VerifyGoalProof(ctx context.Context, id int64) (bool, string, error) {
	proof, err := scanGoalProof(s.db.QueryRowContext(ctx, `SELECT `+goalProofCols+` FROM goal_proofs
WHERE id=$1 AND exploration_id=$2`, id, s.expID))
	if err == sql.ErrNoRows {
		return false, "", ErrGoalProofNotFound
	}
	if err != nil {
		return false, "", err
	}
	goal, err := s.GetNode(proof.GoalNodeID)
	if err != nil {
		return false, "", err
	}
	evidence, err := s.GetNode(proof.EvidenceNodeID)
	if err != nil {
		return false, "", err
	}
	if goal == nil {
		return false, "goal node no longer exists", nil
	}
	if evidence == nil {
		return false, "evidence node no longer exists", nil
	}
	goalDigest, err := canonicalPayloadDigest(goal.Payload)
	if err != nil {
		return false, "", err
	}
	evidenceDigest, err := canonicalPayloadDigest(evidence.Payload)
	if err != nil {
		return false, "", err
	}
	if goalDigest != proof.GoalDigest {
		return false, "goal payload changed after the proof was recorded", nil
	}
	if evidenceDigest != proof.EvidenceDigest {
		return false, "evidence payload changed after the proof was recorded", nil
	}
	return true, "", nil
}
