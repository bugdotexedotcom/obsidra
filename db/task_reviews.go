package db

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// TaskReview is the deterministic settlement audit of a task: what existed when
// it stopped, recorded so a human can tell "nothing left to do" from "gave up
// with work open" without replaying the whole run. It is built from the store,
// not from a model.
type TaskReview struct {
	TaskID             int64     `json:"task_id"`
	Status             string    `json:"status"`
	OpenGoals          int       `json:"open_goals"`
	MetGoals           int       `json:"met_goals"`
	ConfirmedFacts     int       `json:"confirmed_facts"`
	QualifyingFindings int       `json:"qualifying_findings"`
	FalsePositives     int       `json:"false_positives"`
	ReviewedAt         time.Time `json:"reviewed_at"`
}

// BuildTaskReview counts the task's settled state. It does not write.
func (d *DB) BuildTaskReview(ctx context.Context, taskID int64) (TaskReview, error) {
	var r TaskReview
	r.TaskID = taskID
	err := d.QueryRowContext(ctx, `
SELECT t.status,
  (SELECT count(*) FROM exploration_nodes n WHERE n.exploration_id=t.exploration_id AND n.kind='goal' AND n.state='open'),
  (SELECT count(*) FROM exploration_nodes n WHERE n.exploration_id=t.exploration_id AND n.kind='goal' AND n.state='met'),
  (SELECT count(*) FROM exploration_nodes n WHERE n.exploration_id=t.exploration_id AND n.kind='fact' AND n.state='confirmed'),
  (SELECT count(*) FROM findings f WHERE f.task_id=t.id AND COALESCE(f.status,'pending') <> 'false_positive'),
  (SELECT count(*) FROM findings f WHERE f.task_id=t.id AND COALESCE(f.status,'pending')='false_positive')
FROM tasks t WHERE t.id=$1`, taskID).Scan(&r.Status, &r.OpenGoals, &r.MetGoals, &r.ConfirmedFacts, &r.QualifyingFindings, &r.FalsePositives)
	if err == sql.ErrNoRows {
		return TaskReview{}, fmt.Errorf("task %d not found", taskID)
	}
	if err != nil {
		return TaskReview{}, err
	}
	r.ReviewedAt = time.Now()
	return r, nil
}

// RecordTaskReview builds and upserts the review exactly once per settlement.
func (d *DB) RecordTaskReview(ctx context.Context, taskID int64) (TaskReview, error) {
	r, err := d.BuildTaskReview(ctx, taskID)
	if err != nil {
		return TaskReview{}, err
	}
	_, err = d.ExecContext(ctx, `
INSERT INTO task_reviews(task_id, status, open_goals, met_goals, confirmed_facts, qualifying_findings, false_positives, reviewed_at)
VALUES($1,$2,$3,$4,$5,$6,$7,now())
ON CONFLICT (task_id) DO UPDATE SET status=EXCLUDED.status, open_goals=EXCLUDED.open_goals,
  met_goals=EXCLUDED.met_goals, confirmed_facts=EXCLUDED.confirmed_facts,
  qualifying_findings=EXCLUDED.qualifying_findings, false_positives=EXCLUDED.false_positives,
  reviewed_at=now()`, taskID, r.Status, r.OpenGoals, r.MetGoals, r.ConfirmedFacts, r.QualifyingFindings, r.FalsePositives)
	if err != nil {
		return TaskReview{}, err
	}
	return d.GetTaskReview(ctx, taskID)
}

// GetTaskReview returns the recorded review, or ErrNoRows when settlement never
// recorded one (a task that is still running, or one deleted before review).
func (d *DB) GetTaskReview(ctx context.Context, taskID int64) (TaskReview, error) {
	var r TaskReview
	r.TaskID = taskID
	err := d.QueryRowContext(ctx, `SELECT status, open_goals, met_goals, confirmed_facts,
qualifying_findings, false_positives, reviewed_at FROM task_reviews WHERE task_id=$1`, taskID).
		Scan(&r.Status, &r.OpenGoals, &r.MetGoals, &r.ConfirmedFacts, &r.QualifyingFindings, &r.FalsePositives, &r.ReviewedAt)
	return r, err
}
