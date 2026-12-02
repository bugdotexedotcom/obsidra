package db

import (
	"context"
	"strings"
	"time"
)

// CapabilityGateRow is one named authorization boundary on a task's target.
type CapabilityGateRow struct {
	ID          int64     `json:"id"`
	TaskID      int64     `json:"task_id"`
	Host        string    `json:"host"`
	Method      string    `json:"method"`
	URLTemplate string    `json:"url_template"`
	GateCode    string    `json:"gate_code"`
	Principal   string    `json:"principal,omitempty"`
	SeenCount   int64     `json:"seen_count"`
	FirstSeen   time.Time `json:"first_seen_at"`
	LastSeen    time.Time `json:"last_seen_at"`
}

// RecordCapabilityGate upserts one gate observation.
func (d *DB) RecordCapabilityGate(ctx context.Context, g CapabilityGateRow) error {
	if d == nil || g.TaskID <= 0 || g.Host == "" || g.GateCode == "" || g.URLTemplate == "" {
		return nil
	}
	method := strings.ToUpper(strings.TrimSpace(g.Method))
	if method == "" {
		method = "GET"
	}
	_, err := d.ExecContext(ctx, `
INSERT INTO capability_gates(task_id, host, method, url_template, gate_code, principal)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (task_id, host, method, url_template, gate_code) DO UPDATE
SET last_seen_at = now(), seen_count = capability_gates.seen_count + 1,
    principal = CASE WHEN EXCLUDED.principal <> '' THEN EXCLUDED.principal ELSE capability_gates.principal END`,
		g.TaskID, strings.ToLower(g.Host), method, g.URLTemplate, strings.ToLower(g.GateCode), strings.TrimSpace(g.Principal))
	return err
}

// ListCapabilityGates returns a task's gates, most-seen first.
func (d *DB) ListCapabilityGates(ctx context.Context, taskID int64, limit int) ([]CapabilityGateRow, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, task_id, host, method, url_template, gate_code, principal, seen_count, first_seen_at, last_seen_at
FROM capability_gates WHERE task_id=$1 ORDER BY seen_count DESC, id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CapabilityGateRow
	for rows.Next() {
		var g CapabilityGateRow
		if err := rows.Scan(&g.ID, &g.TaskID, &g.Host, &g.Method, &g.URLTemplate, &g.GateCode, &g.Principal, &g.SeenCount, &g.FirstSeen, &g.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// SeededPrincipalRow is a pre-existing account proven by an existence oracle.
type SeededPrincipalRow struct {
	ID         int64     `json:"id"`
	TaskID     int64     `json:"task_id"`
	Host       string    `json:"host"`
	Identifier string    `json:"identifier"`
	OracleCode string    `json:"oracle_code"`
	FirstSeen  time.Time `json:"first_seen_at"`
	LastSeen   time.Time `json:"last_seen_at"`
}

// RecordSeededPrincipal upserts one oracle-proven pre-existing account.
func (d *DB) RecordSeededPrincipal(ctx context.Context, p SeededPrincipalRow) error {
	if d == nil || p.TaskID <= 0 || p.Host == "" || p.Identifier == "" {
		return nil
	}
	code := strings.TrimSpace(p.OracleCode)
	if code == "" {
		code = "email_taken"
	}
	_, err := d.ExecContext(ctx, `
INSERT INTO seeded_principals(task_id, host, identifier, oracle_code)
VALUES ($1,$2,$3,$4)
ON CONFLICT (task_id, host, identifier) DO UPDATE SET last_seen_at = now()`,
		p.TaskID, strings.ToLower(p.Host), strings.ToLower(strings.TrimSpace(p.Identifier)), code)
	return err
}

// ListSeededPrincipals returns oracle-proven pre-existing accounts of a task.
func (d *DB) ListSeededPrincipals(ctx context.Context, taskID int64, limit int) ([]SeededPrincipalRow, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, task_id, host, identifier, oracle_code, first_seen_at, last_seen_at
FROM seeded_principals WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SeededPrincipalRow
	for rows.Next() {
		var p SeededPrincipalRow
		if err := rows.Scan(&p.ID, &p.TaskID, &p.Host, &p.Identifier, &p.OracleCode, &p.FirstSeen, &p.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
