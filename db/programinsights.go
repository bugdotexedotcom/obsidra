package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ProgramInsightRow is one row of program_insights: the model's verdict for one
// program, window and input state. The payload is the JSON the programs package
// renders; the priority and verdict sit in their own columns so the board can order
// by them without decoding it.
type ProgramInsightRow struct {
	ID          int64
	ProgramID   int64
	WindowDays  int
	InputHash   string
	Model       string
	ProfileName string
	Priority    int
	Verdict     string
	Payload     json.RawMessage
	CreatedAt   time.Time
}

const programInsightColumns = `id, program_id, window_days, input_hash, model, profile_name, priority, verdict, payload, created_at`

func scanProgramInsight(sc rowScanner) (ProgramInsightRow, error) {
	var r ProgramInsightRow
	var payload []byte
	err := sc.Scan(&r.ID, &r.ProgramID, &r.WindowDays, &r.InputHash, &r.Model, &r.ProfileName,
		&r.Priority, &r.Verdict, &payload, &r.CreatedAt)
	r.Payload = json.RawMessage(payload)
	return r, err
}

// SaveProgramInsight stores one verdict and returns the stored row. A verdict for an
// input state that already has one is left alone, and stored comes back false, unless
// replace is set: then the row is overwritten and its creation time moves to now, so
// it becomes the newest again and a fresh check is not reported as outdated.
func (d *DB) SaveProgramInsight(row ProgramInsightRow, replace bool) (stored ProgramInsightRow, written bool, err error) {
	if len(row.Payload) == 0 {
		return ProgramInsightRow{}, false, errors.New("program insight payload is empty")
	}
	stored, err = scanProgramInsight(d.QueryRow(`
INSERT INTO program_insights (program_id, window_days, input_hash, model, profile_name, priority, verdict, payload)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)
ON CONFLICT (program_id, window_days, input_hash) DO UPDATE SET
    model        = EXCLUDED.model,
    profile_name = EXCLUDED.profile_name,
    priority     = EXCLUDED.priority,
    verdict      = EXCLUDED.verdict,
    payload      = EXCLUDED.payload,
    created_at   = now()
WHERE $9::boolean
RETURNING `+programInsightColumns,
		row.ProgramID, row.WindowDays, row.InputHash, row.Model, row.ProfileName, row.Priority, row.Verdict,
		string(row.Payload), replace))
	if errors.Is(err, sql.ErrNoRows) {
		return ProgramInsightRow{}, false, nil
	}
	if err != nil {
		return ProgramInsightRow{}, false, fmt.Errorf("saving program insight: %w", err)
	}
	return stored, true, nil
}

// LatestProgramInsights returns the newest insight of each given program for one
// window, keyed by program id. Programs without one are absent. One query serves a
// whole board page.
func (d *DB) LatestProgramInsights(ids []int64, windowDays int) (map[int64]ProgramInsightRow, error) {
	out := make(map[int64]ProgramInsightRow, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := d.Query(`
SELECT DISTINCT ON (program_id) `+programInsightColumns+`
FROM program_insights
WHERE window_days = $1 AND program_id = ANY($2)
ORDER BY program_id, created_at DESC, id DESC`, windowDays, ids)
	if err != nil {
		return nil, fmt.Errorf("listing latest program insights: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanProgramInsight(rows)
		if err != nil {
			return nil, err
		}
		out[r.ProgramID] = r
	}
	return out, rows.Err()
}

// ProgramInsightByHash returns the insight stored for exactly this input state, or
// nil when the model has not judged it. This is the cache lookup.
func (d *DB) ProgramInsightByHash(programID int64, windowDays int, inputHash string) (*ProgramInsightRow, error) {
	r, err := scanProgramInsight(d.QueryRow(`
SELECT `+programInsightColumns+`
FROM program_insights
WHERE program_id = $1 AND window_days = $2 AND input_hash = $3`, programID, windowDays, inputHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading program insight by hash: %w", err)
	}
	return &r, nil
}

// PromoteProgramInsight makes a stored insight the newest of its program and window
// and returns it. It is used when a program comes back to a state the model already
// judged, or when the facts the model saw are unchanged although the program was
// touched, so the board shows that verdict as current.
func (d *DB) PromoteProgramInsight(id int64) (ProgramInsightRow, error) {
	r, err := scanProgramInsight(d.QueryRow(`UPDATE program_insights SET created_at = now() WHERE id = $1
RETURNING `+programInsightColumns, id))
	if err != nil {
		return ProgramInsightRow{}, fmt.Errorf("promoting program insight: %w", err)
	}
	return r, nil
}

// LatestProgramInsightAt returns when the newest insight of any program and window was
// generated. ok is false when none exists.
func (d *DB) LatestProgramInsightAt() (at time.Time, ok bool, err error) {
	var latest sql.NullTime
	if err := d.QueryRow(`SELECT max(created_at) FROM program_insights`).Scan(&latest); err != nil {
		return time.Time{}, false, err
	}
	return latest.Time, latest.Valid, nil
}

// PruneProgramInsights deletes every insight except the newest keep per program and
// window, and returns how many rows it removed. History beyond the last few verdicts
// has no reader: only the newest one is shown.
func (d *DB) PruneProgramInsights(keep int) (int64, error) {
	if keep < 1 {
		keep = 1
	}
	res, err := d.Exec(`
DELETE FROM program_insights WHERE id IN (
    SELECT id FROM (
        SELECT id, row_number() OVER (PARTITION BY program_id, window_days ORDER BY created_at DESC, id DESC) AS rn
        FROM program_insights
    ) ranked
    WHERE rn > $1)`, keep)
	if err != nil {
		return 0, fmt.Errorf("pruning program insights: %w", err)
	}
	return res.RowsAffected()
}

// RecentProgramEventsForPrograms returns, per program, its newest history entries
// since the cutoff (newest first, at most perProgram each). Baseline entries anchor
// the timeline but are not news, so they are never returned.
func (d *DB) RecentProgramEventsForPrograms(ids []int64, since time.Time, perProgram int) (map[int64][]ProgramEvent, error) {
	out := make(map[int64][]ProgramEvent, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	if perProgram <= 0 {
		perProgram = 5
	}
	rows, err := d.Query(`
SELECT id, program_id, kind, summary, payload, occurred_at
FROM (
    SELECT id, program_id, kind, summary, payload, occurred_at,
           row_number() OVER (PARTITION BY program_id ORDER BY occurred_at DESC, id DESC) AS rn
    FROM program_events
    WHERE NOT baseline AND occurred_at >= $1 AND program_id = ANY($2)
) t
WHERE rn <= $3
ORDER BY program_id, occurred_at DESC, id DESC`, since, ids, perProgram)
	if err != nil {
		return nil, fmt.Errorf("listing recent program events: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var e ProgramEvent
		var payload []byte
		if err := rows.Scan(&e.ID, &e.ProgramID, &e.Kind, &e.Summary, &payload, &e.OccurredAt); err != nil {
			return nil, err
		}
		e.Payload = jsonOrNil(payload)
		out[e.ProgramID] = append(out[e.ProgramID], e)
	}
	return out, rows.Err()
}
