package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Cold review roles (strictly isolated, zero shared prompt/transcript with writer).
const (
	ColdRoleTriager     = "cold_triager"
	ColdRoleOwner       = "cold_owner"
	ColdRoleCleanReplay = "clean_replay"
)

// FindingColdReview records one isolated cold-reader verdict or clean-replay outcome.
type FindingColdReview struct {
	ID          int64          `json:"id"`
	FindingID   int64          `json:"finding_id"`
	Role        string         `json:"role"`
	Verdict     string         `json:"verdict"`
	Confidence  string         `json:"confidence"`
	DuplicateOf *int64         `json:"duplicate_of,omitempty"`
	Summary     string         `json:"summary"`
	Details     map[string]any `json:"details,omitempty"`
	Model       string         `json:"model,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
}

// RecordFindingColdReview persists one isolated cold-reader verdict.
func (d *DB) RecordFindingColdReview(ctx context.Context, r FindingColdReview) (FindingColdReview, error) {
	if r.FindingID <= 0 {
		return FindingColdReview{}, errors.New("cold_review: finding_id must be positive")
	}
	switch r.Role {
	case ColdRoleTriager, ColdRoleOwner, ColdRoleCleanReplay:
	default:
		return FindingColdReview{}, errors.New("cold_review: invalid role")
	}
	if strings.TrimSpace(r.Verdict) == "" {
		return FindingColdReview{}, errors.New("cold_review: verdict is required")
	}
	if strings.TrimSpace(r.Confidence) == "" {
		r.Confidence = "medium"
	}
	detRaw, _ := json.Marshal(r.Details)
	if len(detRaw) == 0 || string(detRaw) == "null" {
		detRaw = []byte("{}")
	}
	err := d.QueryRowContext(ctx, `
INSERT INTO finding_cold_reviews (finding_id, role, verdict, confidence, duplicate_of, summary, details, model)
VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8)
RETURNING id, created_at`,
		r.FindingID, r.Role, strings.TrimSpace(r.Verdict), r.Confidence, r.DuplicateOf,
		strings.TrimSpace(r.Summary), string(detRaw), strings.TrimSpace(r.Model),
	).Scan(&r.ID, &r.CreatedAt)
	return r, err
}

// ListFindingColdReviews returns all cold-reader verdicts for a finding, newest first.
func (d *DB) ListFindingColdReviews(ctx context.Context, findingID int64) ([]FindingColdReview, error) {
	rows, err := d.QueryContext(ctx, `
SELECT id, finding_id, role, verdict, confidence, duplicate_of, summary, COALESCE(details, '{}'::jsonb), model, created_at
FROM finding_cold_reviews
WHERE finding_id = $1
ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingColdReview
	for rows.Next() {
		var r FindingColdReview
		var detRaw []byte
		if err := rows.Scan(&r.ID, &r.FindingID, &r.Role, &r.Verdict, &r.Confidence, &r.DuplicateOf,
			&r.Summary, &detRaw, &r.Model, &r.CreatedAt); err != nil {
			return nil, err
		}
		if len(detRaw) > 0 {
			_ = json.Unmarshal(detRaw, &r.Details)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
