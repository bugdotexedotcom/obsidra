package db

import (
	"context"
	"database/sql"
	"fmt"
)

// TaskIntel is a compact read-only rollup of what a task has produced: the facts
// and goals in its graph, its findings by class, and how many distinct issues the
// findings consolidate into. It exists so a planner prompt, the UI or a human can
// read one object instead of four queries.
type TaskIntel struct {
	TaskID             int64            `json:"task_id"`
	Status             string           `json:"status"`
	OpenGoals          int              `json:"open_goals"`
	MetGoals           int              `json:"met_goals"`
	ConfirmedFacts     int              `json:"confirmed_facts"`
	QualifyingFindings int              `json:"qualifying_findings"`
	FindingCases       int              `json:"finding_cases"`
	FindingsByClass    map[string]int64 `json:"findings_by_class"`
}

// BuildTaskIntel computes the rollup.
func (d *DB) BuildTaskIntel(ctx context.Context, taskID int64) (TaskIntel, error) {
	out := TaskIntel{TaskID: taskID, FindingsByClass: map[string]int64{}}
	err := d.QueryRowContext(ctx, `
SELECT t.status,
  (SELECT count(*) FROM exploration_nodes n WHERE n.exploration_id=t.exploration_id AND n.kind='goal' AND n.state='open'),
  (SELECT count(*) FROM exploration_nodes n WHERE n.exploration_id=t.exploration_id AND n.kind='goal' AND n.state='met'),
  (SELECT count(*) FROM exploration_nodes n WHERE n.exploration_id=t.exploration_id AND n.kind='fact' AND n.state='confirmed'),
  (SELECT count(*) FROM findings f WHERE f.task_id=t.id AND COALESCE(f.status,'pending') <> 'false_positive'),
  (SELECT count(*) FROM finding_cases c WHERE c.task_id=t.id AND EXISTS (
     SELECT 1 FROM finding_case_members m JOIN findings f ON f.id=m.finding_id
     WHERE m.case_id=c.id AND COALESCE(f.status,'pending') <> 'false_positive'))
FROM tasks t WHERE t.id=$1`, taskID).
		Scan(&out.Status, &out.OpenGoals, &out.MetGoals, &out.ConfirmedFacts, &out.QualifyingFindings, &out.FindingCases)
	if err == sql.ErrNoRows {
		return TaskIntel{}, fmt.Errorf("task %d not found", taskID)
	}
	if err != nil {
		return TaskIntel{}, err
	}
	rows, err := d.QueryContext(ctx, `SELECT vulnclass, count(*) FROM findings
WHERE task_id=$1 AND COALESCE(status,'pending') <> 'false_positive'
GROUP BY vulnclass ORDER BY count(*) DESC, vulnclass ASC LIMIT 20`, taskID)
	if err != nil {
		return TaskIntel{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var class string
		var count int64
		if err := rows.Scan(&class, &count); err != nil {
			return TaskIntel{}, err
		}
		out.FindingsByClass[class] = count
	}
	return out, rows.Err()
}
