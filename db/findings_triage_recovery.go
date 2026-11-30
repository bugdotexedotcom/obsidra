package db

import (
	"fmt"
	"time"
)

// PendingFinding is one finding that is still waiting for a triage verdict, with the
// task context the retry trigger message needs.
type PendingFinding struct {
	FindingID int64
	NodeID    int64
	TaskID    int64
	CreatedAt time.Time
	TaskDesc  string
	TaskGoal  string
}

// PendingFindingsForTriageRecovery returns findings still pending after minAge (and
// no older than maxAge) whose task is not deleted, oldest first. It is the recovery
// input for triage runs that were interrupted: a one-shot finding trigger never
// retries, so without this a restart mid-triage leaves the finding pending forever.
func (d *DB) PendingFindingsForTriageRecovery(minAge, maxAge time.Duration, limit int) ([]PendingFinding, error) {
	if limit <= 0 || limit > 50 {
		limit = 5
	}
	rows, err := d.Query(`
SELECT f.id, COALESCE(f.node_id,0), f.task_id, f.created_at,
       COALESCE(t.description,''), COALESCE(t.goal,'')
FROM findings f
JOIN tasks t ON t.id = f.task_id
WHERE f.status = 'pending'
  AND f.task_id IS NOT NULL
  AND t.deleted_at IS NULL
  AND f.created_at < now() - $1::interval
  AND f.created_at > now() - $2::interval
ORDER BY f.created_at ASC
LIMIT $3`,
		fmt.Sprintf("%d seconds", int(minAge.Seconds())),
		fmt.Sprintf("%d seconds", int(maxAge.Seconds())),
		limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingFinding
	for rows.Next() {
		var p PendingFinding
		if err := rows.Scan(&p.FindingID, &p.NodeID, &p.TaskID, &p.CreatedAt, &p.TaskDesc, &p.TaskGoal); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
