package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// resetHuntMemorySettings puts the GC settings back to their defaults at test end: they live
// in the shared test database, so a test that tunes them would otherwise change what the next
// test sees.
func resetHuntMemorySettings(t *testing.T, e *insightEnv) {
	t.Helper()
	t.Cleanup(func() {
		_ = e.pg.SetSetting(settingHuntMemoryRetentionDays, strconv.Itoa(defaultHuntMemoryRetentionDays))
		_ = e.pg.SetSetting(settingHuntMemoryMaxRows, strconv.Itoa(defaultHuntMemoryMaxRows))
	})
}

// seedHuntMemory records one attempt for the given host/technique.
func seedHuntMemory(t *testing.T, e *insightEnv, host, class, technique string, outcome db.HuntOutcome) {
	t.Helper()
	if err := e.pg.RecordHuntMemory(t.Context(), db.HuntMemoryEntry{
		ScopeHost: host, VulnClass: class, Technique: technique, Outcome: outcome,
	}); err != nil {
		t.Fatal(err)
	}
}

// ageHuntMemory pushes the row's updated_at back by days, without touching it otherwise.
func ageHuntMemory(t *testing.T, e *insightEnv, host, technique string, days int) {
	t.Helper()
	if _, err := e.pg.Exec(`UPDATE hunt_memory SET updated_at = now() - make_interval(days => $3)
		WHERE scope_host = $1 AND technique = $2`, host, technique, days); err != nil {
		t.Fatal(err)
	}
}

// The reaper deletes rows past the retention window and keeps fresh ones: memory is a prior,
// and a year-old "this is dead" is worse than no memory at all.
func TestHuntMemoryGCPrunesByRetention(t *testing.T) {
	e := newInsightEnv(t)
	host := fmt.Sprintf("gc-%d.test", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = e.pg.Exec(`DELETE FROM hunt_memory WHERE scope_host = $1`, host)
	})
	seedHuntMemory(t, e, host, "ssrf", "oob callback", db.HuntFailed)
	seedHuntMemory(t, e, host, "ssrf", "dns exfil", db.HuntFailed)
	ageHuntMemory(t, e, host, "oob callback", 200)
	resetHuntMemorySettings(t, e)
	if err := e.pg.SetSetting(settingHuntMemoryRetentionDays, "90"); err != nil {
		t.Fatal(err)
	}
	expired, _, err := e.s.pruneHuntMemory(t.Context())
	if err != nil {
		t.Fatalf("pruneHuntMemory: %v", err)
	}
	if expired < 1 {
		t.Fatalf("pruned %d expired rows, want at least the 200-day-old one", expired)
	}
	rows, err := e.pg.SearchHuntMemory(t.Context(), db.HuntMemoryQuery{Host: host})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Technique != "dns exfil" {
		t.Fatalf("rows after prune = %+v, want only the fresh one", rows)
	}
}

// The reaper is wired into the process: with a short cadence the aged row disappears without
// anything calling pruneHuntMemory by hand.
func TestHuntMemoryGCReaperRunsPeriodically(t *testing.T) {
	e := newInsightEnv(t)
	host := fmt.Sprintf("gc-run-%d.test", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = e.pg.Exec(`DELETE FROM hunt_memory WHERE scope_host = $1`, host)
	})
	seedHuntMemory(t, e, host, "sqli", "time-based blind", db.HuntFailed)
	ageHuntMemory(t, e, host, "time-based blind", 10)
	resetHuntMemorySettings(t, e)
	if err := e.pg.SetSetting(settingHuntMemoryRetentionDays, "7"); err != nil {
		t.Fatal(err)
	}
	e.s.huntMemoryGCInterval = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go e.s.runHuntMemoryGC(ctx)

	deadline := time.Now().Add(5 * time.Second)
	for {
		rows, err := e.pg.SearchHuntMemory(t.Context(), db.HuntMemoryQuery{Host: host})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 0 {
			return // the loop pruned it
		}
		if time.Now().After(deadline) {
			t.Fatalf("the reaper did not prune the 10-day-old row within 5s (retention 7d); rows=%+v", rows)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// A bad or absent setting falls back to the default instead of disabling GC, and the values
// are clamped: a settings-page typo must not turn "delete old priors" into "keep forever" or
// "delete everything".
func TestHuntMemoryGCSettingsAreClamped(t *testing.T) {
	e := newInsightEnv(t)
	resetHuntMemorySettings(t, e)
	cases := []struct {
		key  string
		raw  string
		read func() int
		want int
	}{
		{settingHuntMemoryRetentionDays, "", e.s.huntMemoryRetentionDays, defaultHuntMemoryRetentionDays},
		{settingHuntMemoryRetentionDays, "abc", e.s.huntMemoryRetentionDays, defaultHuntMemoryRetentionDays},
		{settingHuntMemoryRetentionDays, "0", e.s.huntMemoryRetentionDays, minHuntMemoryRetentionDays},
		{settingHuntMemoryRetentionDays, "-30", e.s.huntMemoryRetentionDays, minHuntMemoryRetentionDays},
		{settingHuntMemoryRetentionDays, "99999", e.s.huntMemoryRetentionDays, maxHuntMemoryRetentionDays},
		{settingHuntMemoryMaxRows, "", e.s.huntMemoryMaxRows, defaultHuntMemoryMaxRows},
		{settingHuntMemoryMaxRows, "7", e.s.huntMemoryMaxRows, minHuntMemoryMaxRows},
		{settingHuntMemoryMaxRows, "5000000", e.s.huntMemoryMaxRows, maxHuntMemoryMaxRows},
		{settingHuntMemoryMaxRows, "250", e.s.huntMemoryMaxRows, 250},
	}
	for _, c := range cases {
		if err := e.pg.SetSetting(c.key, c.raw); err != nil {
			t.Fatal(err)
		}
		if got := c.read(); got != c.want {
			t.Errorf("%s=%q read back as %d, want %d", c.key, c.raw, got, c.want)
		}
	}
}

// The settings endpoint reports what the reaper would leave behind, including the cluster
// count, so an operator can see the memory's real shape.
func TestHuntMemorySettingsEndpoint(t *testing.T) {
	e := newInsightEnv(t)
	resetHuntMemorySettings(t, e)
	e.s.registerHuntMemory(e.mux)
	host := fmt.Sprintf("gc-view-%d.test", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = e.pg.Exec(`DELETE FROM hunt_memory WHERE scope_host = $1`, host)
	})
	seedHuntMemory(t, e, host, "sql injection", "time-based blind sqli", db.HuntFailed)
	seedHuntMemory(t, e, host, "sql injection", "boolean oracle", db.HuntFailed)
	seedHuntMemory(t, e, host, "ssrf", "oob callback", db.HuntWorked)

	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/settings/hunt-memory", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET hunt-memory settings = %d (%s)", rec.Code, rec.Body.String())
	}
	var view huntMemoryStatsView
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode: %v (%s)", err, rec.Body.String())
	}
	if view.Rows < 3 {
		t.Fatalf("rows = %d, want at least the 3 seeded", view.Rows)
	}
	if view.Clusters < 3 {
		t.Fatalf("clusters = %d, want at least the 3 seeded directions", view.Clusters)
	}
	if view.RetentionDays != defaultHuntMemoryRetentionDays || view.MaxRows != defaultHuntMemoryMaxRows {
		t.Fatalf("limits = %dd/%d, want the defaults", view.RetentionDays, view.MaxRows)
	}
	if view.Oldest == "" || view.Newest == "" {
		t.Fatalf("age range not reported: %+v", view)
	}
	if _, err := strconv.Atoi(view.Oldest[:4]); err != nil {
		t.Fatalf("oldest %q is not a timestamp", view.Oldest)
	}
}

// The reaper's limits need a write path, or "configured by settings" means "configured by a
// psql session". Out-of-range values are refused without touching either setting.
func TestHuntMemorySettingsPut(t *testing.T) {
	e := newInsightEnv(t)
	resetHuntMemorySettings(t, e)
	e.s.registerHuntMemory(e.mux)
	put := func(body string) (int, map[string]any) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/api/settings/hunt-memory", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		e.mux.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	code, out := put(`{"retention_days":30,"max_rows":500}`)
	if code != http.StatusOK {
		t.Fatalf("PUT hunt-memory = %d (%v)", code, out)
	}
	if out["retention_days"] != float64(30) || out["max_rows"] != float64(500) {
		t.Fatalf("saved limits = %v, want 30/500", out)
	}
	if e.s.huntMemoryRetentionDays() != 30 || e.s.huntMemoryMaxRows() != 500 {
		t.Fatalf("reaper reads %d/%d, want the saved 30/500", e.s.huntMemoryRetentionDays(), e.s.huntMemoryMaxRows())
	}
	// A partial update changes only what it names.
	code, out = put(`{"retention_days":90}`)
	if code != http.StatusOK || out["max_rows"] != float64(500) || out["retention_days"] != float64(90) {
		t.Fatalf("partial PUT = %d %v, want retention 90 and max_rows kept at 500", code, out)
	}
	// Out-of-range and empty bodies are refused, leaving the settings as they were.
	for _, body := range []string{
		`{"retention_days":0}`, `{"retention_days":99999}`, `{"max_rows":1}`, `{}`,
		// A body naming a valid retention and an invalid cap must change neither.
		`{"retention_days":45,"max_rows":1}`,
	} {
		if code, _ := put(body); code != http.StatusBadRequest {
			t.Errorf("PUT %s = %d, want 400", body, code)
		}
	}
	if e.s.huntMemoryRetentionDays() != 90 || e.s.huntMemoryMaxRows() != 500 {
		t.Fatalf("a rejected change altered the settings: %d/%d", e.s.huntMemoryRetentionDays(), e.s.huntMemoryMaxRows())
	}
}
