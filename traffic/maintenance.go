package traffic

import (
	"context"
	"errors"
	"os"
	"path/filepath"
)

// CompactResult reports index.sqlite size before and after compaction.
type CompactResult struct {
	BeforeBytes int64 `json:"before_bytes"`
	AfterBytes  int64 `json:"after_bytes"`
	Reclaimed   int64 `json:"reclaimed_bytes"`
	FullVacuum  bool  `json:"full_vacuum"`
}

// CompactIndex enables incremental auto_vacuum and reclaims free pages from the
// traffic SQLite index to prevent multi-gigabyte startup stalls.
func (t *Traffic) CompactIndex(ctx context.Context, full bool) (CompactResult, error) {
	if t == nil || t.db == nil {
		return CompactResult{}, errors.New("traffic index unavailable")
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	idxPath := filepath.Join(t.dir, "_index", "index.sqlite")
	var before int64
	if fi, err := os.Stat(idxPath); err == nil {
		before = fi.Size()
	}
	if _, err := t.db.ExecContext(ctx, `PRAGMA auto_vacuum = INCREMENTAL`); err != nil {
		return CompactResult{}, err
	}
	if full {
		if _, err := t.db.ExecContext(ctx, `VACUUM`); err != nil {
			return CompactResult{}, err
		}
	} else {
		if _, err := t.db.ExecContext(ctx, `PRAGMA incremental_vacuum`); err != nil {
			return CompactResult{}, err
		}
	}
	var after int64
	if fi, err := os.Stat(idxPath); err == nil {
		after = fi.Size()
	}
	reclaimed := before - after
	if reclaimed < 0 {
		reclaimed = 0
	}
	return CompactResult{
		BeforeBytes: before,
		AfterBytes:  after,
		Reclaimed:   reclaimed,
		FullVacuum:  full,
	}, nil
}
