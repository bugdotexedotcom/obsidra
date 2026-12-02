package db

import (
	"context"
	"strings"
	"time"
)

// TargetIdentity is one account/centre/tenant the engine itself minted on a target.
// It exists because the signup endpoints are existence oracles: after we register an
// address ourselves, a later "409 email_taken" on it proves nothing about seeding.
type TargetIdentity struct {
	ID         int64     `json:"id"`
	TaskID     int64     `json:"task_id"`
	Kind       string    `json:"kind"`
	Identifier string    `json:"identifier"`
	Host       string    `json:"host,omitempty"`
	Source     string    `json:"source"`
	FirstSeen  time.Time `json:"first_seen_at"`
	LastSeen   time.Time `json:"last_seen_at"`
}

// RecordTargetIdentity upserts one engine-minted identity. Idempotent on
// (task, kind, identifier); returns true when the row was new.
func (d *DB) RecordTargetIdentity(ctx context.Context, in TargetIdentity) (bool, error) {
	if d == nil || in.TaskID <= 0 {
		return false, nil
	}
	ident := strings.ToLower(strings.TrimSpace(in.Identifier))
	if ident == "" {
		return false, nil
	}
	kind := strings.TrimSpace(in.Kind)
	if kind == "" {
		kind = "account"
	}
	source := strings.TrimSpace(in.Source)
	if source == "" {
		source = "traffic"
	}
	res, err := d.ExecContext(ctx, `
INSERT INTO target_identities(task_id, kind, identifier, host, source)
VALUES ($1,$2,$3,$4,$5)
ON CONFLICT (task_id, kind, identifier) DO UPDATE SET last_seen_at = now()`,
		in.TaskID, kind, ident, strings.TrimSpace(in.Host), source)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// ListTargetIdentities returns the identities recorded for a task, newest first.
func (d *DB) ListTargetIdentities(ctx context.Context, taskID int64, limit int) ([]TargetIdentity, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, task_id, kind, identifier, host, source, first_seen_at, last_seen_at
FROM target_identities WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TargetIdentity
	for rows.Next() {
		var t TargetIdentity
		if err := rows.Scan(&t.ID, &t.TaskID, &t.Kind, &t.Identifier, &t.Host, &t.Source, &t.FirstSeen, &t.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// WeOwnIdentity reports whether the engine minted identifier on this task (case-insensitive).
// A worker uses it to decide that an existence oracle hit is its own registration.
func (d *DB) WeOwnIdentity(ctx context.Context, taskID int64, identifier string) (bool, error) {
	if d == nil || taskID <= 0 {
		return false, nil
	}
	var n int
	err := d.QueryRowContext(ctx, `SELECT count(*) FROM target_identities
WHERE task_id=$1 AND lower(identifier)=lower($2)`, taskID, strings.TrimSpace(identifier)).Scan(&n)
	return n > 0, err
}
