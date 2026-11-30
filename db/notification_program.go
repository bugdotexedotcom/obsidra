package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"obsidra/notify"
)

// AddProgramNotificationEvent queues a bounty program alert as a notification event.
//
// kind must be one of the notify.EventProgram* kinds. The event has no finding, so finding_id
// is 0, and the stored snapshot is stamped with kind and a zero finding id whatever the caller
// set, because fan-out and rendering decide by those two fields. At most
// notify.MaxProgramAssets assets are stored; AssetsAdded keeps the true total.
//
// dedupeKey makes the call safe to repeat: a poller that retries, or crashes after writing the
// event and polls again, derives the same alert, and the same key returns the existing event
// with created=false instead of notifying twice. The key is global and never expires, so it
// must name the alert (for example program, kind and a digest of the asset set) and not the
// poll. A blank key stores NULL and disables the check.
func (d *DB) AddProgramNotificationEvent(ctx context.Context, kind string, snap notify.Snapshot, dedupeKey string) (id int64, created bool, err error) {
	if !notify.IsProgramEvent(kind) {
		return 0, false, fmt.Errorf("%q is not a bounty program event kind", kind)
	}
	snap.Kind = kind
	snap.FindingID = 0
	if len(snap.ProgramAssets) > notify.MaxProgramAssets {
		// Clip a copy: the caller keeps using its own slice.
		snap.ProgramAssets = slices.Clone(snap.ProgramAssets[:notify.MaxProgramAssets])
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return 0, false, fmt.Errorf("failed to marshal the notification event snapshot: %w", err)
	}

	if strings.TrimSpace(dedupeKey) == "" {
		err = d.QueryRowContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,0,$2) RETURNING id`,
			kind, string(raw)).Scan(&id)
		return id, err == nil, err
	}
	err = d.QueryRowContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot,dedupe_key) VALUES($1,0,$2,$3)
ON CONFLICT DO NOTHING RETURNING id`, kind, string(raw), dedupeKey).Scan(&id)
	if err == nil {
		return id, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, false, err
	}
	// The key is taken, by an earlier poll or a concurrent one. The id is read in a new
	// statement: a concurrent winner's row is not visible to the insert's own snapshot.
	err = d.QueryRowContext(ctx, `SELECT id FROM notification_events WHERE dedupe_key=$1`, dedupeKey).Scan(&id)
	return id, false, err
}
