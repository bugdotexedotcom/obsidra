package db

import (
	"context"
	"database/sql"
	"time"
)

// LastQualifyingFindingAt returns when the task last gained a finding that counts
// for the idle checkpoint. False positives never count; an empty task reports
// ok=false so the caller can fall back to the task's start time.
func (d *DB) LastQualifyingFindingAt(ctx context.Context, taskID int64) (time.Time, bool, error) {
	var at time.Time
	err := d.QueryRowContext(ctx, `SELECT max(created_at) FROM findings
WHERE task_id=$1 AND COALESCE(status,'pending') <> 'false_positive'`, taskID).Scan(&at)
	if err == sql.ErrNoRows || at.IsZero() {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return at, true, nil
}

// NoResultChecked reports whether the idle checkpoint was already claimed for the
// task.
func (d *DB) NoResultChecked(ctx context.Context, taskID int64) (bool, error) {
	var at sql.NullTime
	err := d.QueryRowContext(ctx, `SELECT no_result_checked_at FROM tasks WHERE id=$1`, taskID).Scan(&at)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return at.Valid, err
}

// ClaimNoResultCheckpoint records the claim exactly once. Two coordinators (for
// example after a restart) cannot both stop the task, and a claimed checkpoint is
// never reopened.
func (d *DB) ClaimNoResultCheckpoint(ctx context.Context, taskID int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE tasks SET no_result_checked_at=now()
WHERE id=$1 AND no_result_checked_at IS NULL AND deleted_at IS NULL`, taskID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
