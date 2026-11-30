package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Hunt-memory garbage collection.
//
// Memory is a PRIOR, not a record: it exists to stop a new task re-walking a direction that
// was already exhausted. Two things go wrong if nothing ever deletes from it.
//
//   - Age: an attempt from a year ago says little about the target today. An application
//     that was rebuilt, a host that changed owners, a class that was patched - all of them
//     leave rows that call a live direction "dead" long after it stopped being dead.
//   - Volume: one row per (host, class, technique) means an install that hunts thousands of
//     hosts accumulates rows forever, and recall queries scan them all.
//
// So the reaper prunes by retention, then caps the table at the most recently touched rows.
// Both limits are settings, because the right TTL depends on how fast a program changes.
const (
	// huntMemoryGCInterval is how often the reaper looks. Pruning is cheap and idempotent,
	// and a 6-hour cadence keeps an idle instance from waking up every minute to delete
	// nothing.
	huntMemoryGCInterval = 6 * time.Hour

	// settingHuntMemoryRetentionDays is the age after which a row is deleted.
	settingHuntMemoryRetentionDays = "hunt_memory_retention_days"
	// settingHuntMemoryMaxRows is the row cap, newest kept.
	settingHuntMemoryMaxRows = "hunt_memory_max_rows"

	// defaults: a quarter of a year is long enough for a bounty program's scope to change
	// and short enough that a direction is re-tested reasonably often; 20000 rows is far
	// more than any single task looks at.
	defaultHuntMemoryRetentionDays = 90
	defaultHuntMemoryMaxRows       = 20_000

	minHuntMemoryRetentionDays = 1
	maxHuntMemoryRetentionDays = 3650
	minHuntMemoryMaxRows       = 100
	maxHuntMemoryMaxRows       = 1_000_000
)

// huntMemoryGCDelay is the reaper cadence: the package default unless a test shortened it.
func (s *Server) huntMemoryGCDelay() time.Duration {
	if s.huntMemoryGCInterval > 0 {
		return s.huntMemoryGCInterval
	}
	return huntMemoryGCInterval
}

// runHuntMemoryGC prunes on a fixed cadence until the process context is cancelled.
func (s *Server) runHuntMemoryGC(ctx context.Context) {
	ticker := time.NewTicker(s.huntMemoryGCDelay())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, _, err := s.pruneHuntMemory(ctx); err != nil && ctx.Err() == nil {
				log.Printf("[memory] hunt-memory prune failed: %v", err)
			}
		}
	}
}

// pruneHuntMemory deletes rows past the retention window and rows beyond the row cap. It
// returns what was deleted so the test (and the log) can prove the work happened rather
// than trusting that no error means pruning occurred.
func (s *Server) pruneHuntMemory(ctx context.Context) (expired, overflow int64, err error) {
	pg := s.programsDB()
	if pg == nil {
		return 0, 0, nil
	}
	retentionDays := s.huntMemoryRetentionDays()
	expired, err = pg.PruneHuntMemory(ctx, time.Duration(retentionDays)*24*time.Hour)
	if err != nil {
		return 0, 0, err
	}
	maxRows := s.huntMemoryMaxRows()
	overflow, err = pg.PruneHuntMemoryToLimit(ctx, maxRows)
	if err != nil {
		return expired, 0, err
	}
	if expired > 0 || overflow > 0 {
		rows, oldest, _, serr := pg.HuntMemoryStats(ctx)
		if serr != nil {
			log.Printf("[memory] hunt-memory pruned %d expired and %d over the %d-row cap (stats unavailable: %v)",
				expired, overflow, maxRows, serr)
			return expired, overflow, nil
		}
		log.Printf("[memory] hunt-memory pruned %d expired (retention %dd) and %d over the %d-row cap; %d rows remain, oldest %s",
			expired, retentionDays, overflow, maxRows, rows, oldest.UTC().Format("2006-01-02"))
	}
	return expired, overflow, nil
}

// huntMemoryRetentionDays reads the retention setting, clamped to a sane range. A bad or
// absent value falls back to the default instead of disabling GC: a typo in a settings page
// must not turn "delete old priors" into "keep everything forever".
func (s *Server) huntMemoryRetentionDays() int {
	return s.intSetting(settingHuntMemoryRetentionDays, defaultHuntMemoryRetentionDays,
		minHuntMemoryRetentionDays, maxHuntMemoryRetentionDays)
}

// huntMemoryMaxRows reads the row cap, clamped the same way.
func (s *Server) huntMemoryMaxRows() int {
	return s.intSetting(settingHuntMemoryMaxRows, defaultHuntMemoryMaxRows,
		minHuntMemoryMaxRows, maxHuntMemoryMaxRows)
}

// intSetting reads one integer setting, falling back to def and clamping to [min,max].
func (s *Server) intSetting(key string, def, min, max int) int {
	pg := s.programsDB()
	if pg == nil {
		return def
	}
	raw, _, err := pg.GetSetting(key)
	if err != nil {
		return def
	}
	v, convErr := strconv.Atoi(strings.TrimSpace(raw))
	if convErr != nil {
		return def
	}
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

// huntMemoryStatsView is the diagnostics shape for the settings page and the tests: what the
// reaper would leave behind right now, and the limits it would apply.
type huntMemoryStatsView struct {
	Rows          int    `json:"rows"`
	Oldest        string `json:"oldest,omitempty"`
	Newest        string `json:"newest,omitempty"`
	RetentionDays int    `json:"retention_days"`
	MaxRows       int    `json:"max_rows"`
	Clusters      int    `json:"clusters"`
}

// huntMemoryStats reports the table's size, age range and cluster count together with the
// configured limits.
func (s *Server) huntMemoryStats(ctx context.Context) (huntMemoryStatsView, error) {
	view := huntMemoryStatsView{
		RetentionDays: s.huntMemoryRetentionDays(),
		MaxRows:       s.huntMemoryMaxRows(),
	}
	pg := s.programsDB()
	if pg == nil {
		return view, nil
	}
	rows, oldest, newest, err := pg.HuntMemoryStats(ctx)
	if err != nil {
		return view, err
	}
	view.Rows = rows
	if rows > 0 {
		view.Oldest = oldest.UTC().Format(time.RFC3339)
		view.Newest = newest.UTC().Format(time.RFC3339)
	}
	clusters, err := pg.CountHuntMemoryClusters(ctx)
	if err != nil {
		return view, err
	}
	view.Clusters = clusters
	return view, nil
}

// registerHuntMemory exposes the memory reaper's state to the settings page. It is read-only
// on purpose: the reaper owns deletion, and a page button that deletes priors on a whim is a
// footgun. The limits are edited through the normal settings keys.
func (s *Server) registerHuntMemory(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/settings/hunt-memory", s.huntMemorySettingsGet)
	mux.HandleFunc("PUT /api/settings/hunt-memory", s.huntMemorySettingsPut)
}

// huntMemorySettingsGet reports size, age range, cluster count and the configured limits.
func (s *Server) huntMemorySettingsGet(w http.ResponseWriter, r *http.Request) {
	view, err := s.huntMemoryStats(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, view)
}

// huntMemorySettingsPut updates the retention window and/or the row cap. Values are validated
// against the same clamps the reaper applies, so the page can never persist a value the reaper
// would silently reject - and a rejected change leaves both settings untouched.
func (s *Server) huntMemorySettingsPut(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		RetentionDays *int `json:"retention_days"`
		MaxRows       *int `json:"max_rows"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if req.RetentionDays == nil && req.MaxRows == nil {
		writeErr(w, 400, "pass retention_days or max_rows")
		return
	}
	// Validate BOTH fields before writing either: a body that names a good retention and a bad
	// row cap must not leave the retention changed.
	if req.RetentionDays != nil {
		v := *req.RetentionDays
		if v < minHuntMemoryRetentionDays || v > maxHuntMemoryRetentionDays {
			writeErr(w, 400, fmt.Sprintf("retention_days must be between %d and %d",
				minHuntMemoryRetentionDays, maxHuntMemoryRetentionDays))
			return
		}
	}
	if req.MaxRows != nil {
		v := *req.MaxRows
		if v < minHuntMemoryMaxRows || v > maxHuntMemoryMaxRows {
			writeErr(w, 400, fmt.Sprintf("max_rows must be between %d and %d",
				minHuntMemoryMaxRows, maxHuntMemoryMaxRows))
			return
		}
	}
	if req.RetentionDays != nil {
		if err := pg.SetSetting(settingHuntMemoryRetentionDays, strconv.Itoa(*req.RetentionDays)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.MaxRows != nil {
		if err := pg.SetSetting(settingHuntMemoryMaxRows, strconv.Itoa(*req.MaxRows)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	view, err := s.huntMemoryStats(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, view)
}
