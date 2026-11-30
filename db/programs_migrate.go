package db

import (
	"context"
	"fmt"
)

// programsFreshnessFlag marks the one-time freshness migration as done.
const programsFreshnessFlag = "programs_freshness_v1"

// migrateProgramFreshnessV1 converts the tracker's pre-freshness data once.
//
// Before the freshness model every asset was dated by when this instance first read it
// and the first read of each aspect (policy, bounty table, scope, state) was recorded
// as a change. Everything stored therefore describes the instance's own startup, not the
// programs. What can be trusted is kept: platform-supplied asset dates. The rest is
// marked as baseline so it is never reported as new, and it stays available in the
// history behind the baseline toggle instead of being deleted.
func (d *DB) migrateProgramFreshnessV1() error {
	if v, _, _ := d.GetSetting(programsFreshnessFlag); v == "done" {
		return nil
	}
	ctx := context.Background()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit

	steps := []struct{ what, query string }{
		// Every program that exists now was found before the model could tell a launch
		// from a first sighting.
		{"program baseline", `UPDATE bounty_programs SET baseline = true, last_change_at = NULL`},
		// A platform with stored programs has already been indexed.
		{"platform baseline", `INSERT INTO program_poll_state(platform, baselined_at)
			SELECT DISTINCT platform, now() FROM bounty_programs
			ON CONFLICT (platform) DO UPDATE SET baselined_at = COALESCE(program_poll_state.baselined_at, EXCLUDED.baselined_at)`},
		// A dated asset keeps its date, however old; an undated one stays unknown.
		{"asset dates", `UPDATE program_scope SET added_at = platform_created_at, added_source = 'platform'
			WHERE platform_created_at IS NOT NULL AND added_at IS NULL`},
		{"history baseline", `UPDATE program_events SET baseline = true`},
		// Freshness is only as good as the poll cadence; the old default was 20 minutes.
		{"poll cadence", `UPDATE program_poll_state SET poll_interval_seconds = 600 WHERE poll_interval_seconds = 1200`},
	}
	for _, step := range steps {
		if _, err := tx.ExecContext(ctx, step.query); err != nil {
			return fmt.Errorf("programs freshness migration (%s): %w", step.what, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value) VALUES ($1, 'done')
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, programsFreshnessFlag); err != nil {
		return err
	}
	return tx.Commit()
}
