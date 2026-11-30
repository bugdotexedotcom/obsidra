package db

import (
	"context"
	"database/sql"
	"strings"
)

// Planner handoff: a planner round returns its rationale, and storing it carries
// the thread to the next round, a restarted task, or a failover LLM profile that
// has no memory of the previous one.

// SavePlannerHandoff replaces the exploration's handoff with this round's text.
func (d *DB) SavePlannerHandoff(ctx context.Context, explorationID int64, summary string) error {
	summary = strings.TrimSpace(summary)
	if summary == "" {
		return nil
	}
	_, err := d.ExecContext(ctx, `INSERT INTO planner_handoffs(exploration_id, summary)
VALUES($1,$2) ON CONFLICT (exploration_id) DO UPDATE SET summary=EXCLUDED.summary, updated_at=now()`, explorationID, summary)
	return err
}

// PlannerHandoff returns the latest handoff, if any.
func (d *DB) PlannerHandoff(ctx context.Context, explorationID int64) (string, bool, error) {
	var summary string
	err := d.QueryRowContext(ctx, `SELECT summary FROM planner_handoffs WHERE exploration_id=$1`, explorationID).Scan(&summary)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return summary, true, nil
}

// SavePlannerHandoff records this round's handoff for the store's exploration.
func (s *ExplorationStore) SavePlannerHandoff(summary string) error {
	return s.db.SavePlannerHandoff(context.Background(), s.expID, summary)
}

// PlannerHandoff returns the exploration's latest handoff, if any.
func (s *ExplorationStore) PlannerHandoff() (string, bool) {
	summary, ok, err := s.db.PlannerHandoff(context.Background(), s.expID)
	if err != nil {
		return "", false
	}
	return summary, ok
}
