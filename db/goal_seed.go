package db

import "database/sql"

// ClaimGoalSeeding atomically claims the right to seed one exploration's goals. The
// first caller wins; restarts and concurrent admissions see false and skip. This is the
// cross-process counterpart of the in-process goalSeedMu.
func (d *DB) ClaimGoalSeeding(explorationID int64) (bool, error) {
	var id int64
	err := d.QueryRow(`INSERT INTO goal_seeding(exploration_id) VALUES ($1)
		ON CONFLICT (exploration_id) DO NOTHING RETURNING exploration_id`, explorationID).Scan(&id)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}
