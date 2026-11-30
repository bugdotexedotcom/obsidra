package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"obsidra/db"
	"obsidra/programs"
)

type apiFixture struct {
	t       *testing.T
	pg      *db.DB
	handler http.Handler
	token   string
}

func newAPIFixture(t *testing.T) *apiFixture {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	s := &Server{m: &Manager{pg: pg}, jwtKey: []byte("programs-fresh-test-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return &apiFixture{t: t, pg: pg, handler: s.Handler(), token: token}
}

func (f *apiFixture) get(path string, into any) int {
	f.t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+f.token)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if into != nil && rec.Code == 200 {
		if err := json.Unmarshal(rec.Body.Bytes(), into); err != nil {
			f.t.Fatalf("decoding %s: %v\n%s", path, err, rec.Body.String())
		}
	}
	return rec.Code
}

// seed creates a program with a baseline, then a real add, through the real poller path.
func (f *apiFixture) seed(platform string, baseline bool, state string) (id int64, handle string) {
	f.t.Helper()
	handle = fmt.Sprintf("api-%d", time.Now().UnixNano())
	id, _, err := f.pg.UpsertBountyProgram(&db.BountyProgram{Platform: platform, Handle: handle, Name: "API " + handle, Baseline: baseline})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM bounty_programs WHERE id = $1`, id)
		_, _ = f.pg.Exec(`DELETE FROM notification_events WHERE snapshot->>'program_handle' = $1`, handle)
	})
	poller := newProgramPoller(f.pg)
	src := &scriptedSource{scopes: asScope("old-a.example.com", "old-b.example.com")}
	snap := programs.Snapshot{Name: "API " + handle, SubmissionState: state, State: state, OffersBounties: true, Handle: handle, Platform: platform}
	run := func() {
		prev, err := f.pg.GetBountyProgram(id)
		if err != nil {
			f.t.Fatal(err)
		}
		var st db.ProgramPollState
		if err := poller.applyProgram(context.Background(), src, snap, programRound{ID: id, Prev: prev, Baseline: prev.Baseline}, true, &st); err != nil {
			f.t.Fatal(err)
		}
	}
	run() // baseline read
	src.scopes = asScope("old-a.example.com", "old-b.example.com", "fresh-1.example.com", "fresh-2.example.com")
	run() // real adds
	return id, handle
}

func TestProgramsAPIReportsOnlyRealFreshAssets(t *testing.T) {
	f := newAPIFixture(t)
	id, handle := f.seed(programs.PlatformHackerOne, true, "open")

	var list struct {
		Programs []struct {
			ID            int64   `json:"id"`
			ScopeTotal    int     `json:"scope_total"`
			FreshScope    int     `json:"fresh_scope"`
			NewestAssetAt *string `json:"newest_asset_at"`
		} `json:"programs"`
		Counts db.ProgramCounts `json:"counts"`
	}
	if code := f.get("/api/programs?query="+handle+"&sort=fresh&fresh=1", &list); code != 200 {
		t.Fatalf("list status %d", code)
	}
	if len(list.Programs) != 1 || list.Programs[0].ID != id {
		t.Fatalf("fresh list = %+v", list.Programs)
	}
	got := list.Programs[0]
	if got.ScopeTotal != 4 || got.FreshScope != 2 || got.NewestAssetAt == nil {
		t.Fatalf("aggregates = %+v, want 4 active and only the 2 real adds fresh", got)
	}

	var detail struct {
		Program struct {
			FreshScope int `json:"fresh_scope"`
			ScopeTotal int `json:"scope_total"`
		} `json:"program"`
		Scope []struct {
			Identifier  string  `json:"identifier"`
			AddedAt     *string `json:"added_at"`
			AddedSource string  `json:"added_source"`
		} `json:"scope"`
		History []struct {
			Kind     string `json:"kind"`
			Baseline bool   `json:"baseline"`
		} `json:"history"`
	}
	if code := f.get(fmt.Sprintf("/api/programs/%d", id), &detail); code != 200 {
		t.Fatalf("detail status %d", code)
	}
	if detail.Program.FreshScope != 2 || detail.Program.ScopeTotal != 4 {
		t.Fatalf("detail counts = %+v", detail.Program)
	}
	for _, row := range detail.Scope {
		isFresh := row.Identifier == "fresh-1.example.com" || row.Identifier == "fresh-2.example.com"
		if isFresh && (row.AddedAt == nil || row.AddedSource != "observed") {
			t.Errorf("%s should be observed and dated: %+v", row.Identifier, row)
		}
		if !isFresh && row.AddedAt != nil {
			t.Errorf("%s existed before tracking and must have no add date: %+v", row.Identifier, row)
		}
	}
	for _, ev := range detail.History {
		if ev.Baseline {
			t.Errorf("the default history must not include baseline events: %+v", ev)
		}
	}
	if len(detail.History) != 1 || detail.History[0].Kind != "scope_changed" {
		t.Fatalf("history = %+v, want only the real scope change", detail.History)
	}

	var withBaseline struct {
		Events []struct {
			Kind     string `json:"kind"`
			Baseline bool   `json:"baseline"`
		} `json:"events"`
	}
	f.get(fmt.Sprintf("/api/programs/%d/history?baseline=1", id), &withBaseline)
	baselineKinds := map[string]bool{}
	for _, ev := range withBaseline.Events {
		if ev.Baseline {
			baselineKinds[ev.Kind] = true
		}
	}
	if !baselineKinds["first_seen"] || !baselineKinds["scope_baselined"] {
		t.Fatalf("baseline=1 must expose the anchor events, got %+v", withBaseline.Events)
	}
}

func TestNewAssetsAPIGroupsAndFilters(t *testing.T) {
	f := newAPIFixture(t)
	id, _ := f.seed(programs.PlatformHackenProof, true, "open")

	var res struct {
		Since         string `json:"since"`
		TotalAssets   int    `json:"total_assets"`
		TotalPrograms int    `json:"total_programs"`
		Groups        []struct {
			ProgramID int64 `json:"program_id"`
			Count     int   `json:"count"`
			Assets    []struct {
				Identifier  string `json:"identifier"`
				AddedSource string `json:"added_source"`
			} `json:"assets"`
		} `json:"groups"`
	}
	if code := f.get("/api/programs/new-assets?since=24h&platform=hackenproof&program_id="+fmt.Sprint(id), &res); code != 200 {
		t.Fatalf("status %d", code)
	}
	if len(res.Groups) != 1 || res.Groups[0].ProgramID != id || res.Groups[0].Count != 2 || len(res.Groups[0].Assets) != 2 {
		t.Fatalf("groups = %+v", res.Groups)
	}
	if res.TotalAssets != 2 || res.TotalPrograms != 1 {
		t.Fatalf("totals = %d assets in %d programs", res.TotalAssets, res.TotalPrograms)
	}
	if code := f.get("/api/programs/new-assets?since=banana", nil); code != 400 {
		t.Errorf("a bad window must be rejected, got %d", code)
	}
	if code := f.get("/api/programs/new-assets?platform=nope", nil); code != 400 {
		t.Errorf("an unknown platform must be rejected, got %d", code)
	}
}

func TestFeedAPIStartsAtNowAndStreamsNews(t *testing.T) {
	f := newAPIFixture(t)
	// A real instance always holds baseline events by the time anyone polls the feed.
	f.seed(programs.PlatformHackenProof, true, "open")

	var first struct {
		Events   []any `json:"events"`
		LatestID int64 `json:"latest_id"`
	}
	if code := f.get("/api/programs/feed?after=0", &first); code != 200 {
		t.Fatalf("status %d", code)
	}
	if len(first.Events) != 0 {
		t.Fatalf("the first call must not replay history as alerts: %d events", len(first.Events))
	}

	id, handle := f.seed(programs.PlatformHackerOne, true, "open")
	var next struct {
		Events []struct {
			ID            int64          `json:"id"`
			Kind          string         `json:"kind"`
			Summary       string         `json:"summary"`
			ProgramID     int64          `json:"program_id"`
			ProgramHandle string         `json:"program_handle"`
			Platform      string         `json:"platform"`
			Payload       map[string]any `json:"payload"`
		} `json:"events"`
		LatestID int64 `json:"latest_id"`
	}
	if code := f.get(fmt.Sprintf("/api/programs/feed?after=%d&kinds=assets", first.LatestID), &next); code != 200 {
		t.Fatalf("status %d", code)
	}
	var mine *struct {
		ID            int64          `json:"id"`
		Kind          string         `json:"kind"`
		Summary       string         `json:"summary"`
		ProgramID     int64          `json:"program_id"`
		ProgramHandle string         `json:"program_handle"`
		Platform      string         `json:"platform"`
		Payload       map[string]any `json:"payload"`
	}
	for i := range next.Events {
		if next.Events[i].ProgramID == id {
			mine = &next.Events[i]
		}
	}
	if mine == nil {
		t.Fatalf("the real add is missing from the feed: %+v", next.Events)
	}
	if mine.Kind != "assets" || mine.ProgramHandle != handle || mine.Platform != programs.PlatformHackerOne {
		t.Fatalf("event = %+v", mine)
	}
	if want := "2 new assets in API " + handle + " (HackerOne)"; mine.Summary != want {
		t.Errorf("summary = %q, want %q", mine.Summary, want)
	}
	assets, _ := mine.Payload["assets"].([]any)
	if len(assets) != 2 {
		t.Errorf("payload assets = %v, want the two new identifiers", mine.Payload)
	}
	if next.LatestID < mine.ID {
		t.Errorf("latest_id %d is behind the event %d", next.LatestID, mine.ID)
	}

	var none struct {
		Events []any `json:"events"`
	}
	f.get(fmt.Sprintf("/api/programs/feed?after=%d", next.LatestID), &none)
	if len(none.Events) != 0 {
		t.Errorf("a cursor at the newest id must return nothing, got %d", len(none.Events))
	}
}

func TestScopeDiffAndLogAPI(t *testing.T) {
	f := newAPIFixture(t)
	id, _ := f.seed(programs.PlatformHackerOne, true, "open")

	var diff struct {
		Counts  map[string]int                `json:"counts"`
		Added   []struct{ Identifier string } `json:"added"`
		Removed []any                         `json:"removed"`
		Edited  []any                         `json:"edited"`
		Readded []any                         `json:"readded"`
	}
	if code := f.get(fmt.Sprintf("/api/programs/%d/scope/diff?since=7d", id), &diff); code != 200 {
		t.Fatalf("status %d", code)
	}
	if diff.Counts["added"] != 2 || len(diff.Added) != 2 {
		t.Fatalf("diff = %+v", diff)
	}
	if diff.Removed == nil || diff.Edited == nil || diff.Readded == nil {
		t.Errorf("empty lists must serialize as arrays, not null")
	}

	var log struct {
		Changes []struct {
			Change     string `json:"change"`
			Identifier string `json:"identifier"`
		} `json:"changes"`
	}
	if code := f.get(fmt.Sprintf("/api/programs/%d/scope/log?change=added", id), &log); code != 200 {
		t.Fatalf("status %d", code)
	}
	if len(log.Changes) != 2 {
		t.Fatalf("log = %+v", log.Changes)
	}
	if code := f.get(fmt.Sprintf("/api/programs/%d/scope/log?change=bogus", id), nil); code != 400 {
		t.Errorf("a bad change filter must be rejected, got %d", code)
	}
	if code := f.get("/api/programs/99999999/scope/diff", nil); code != 404 {
		t.Errorf("an unknown program must be 404, got %d", code)
	}
}

func TestParseSince(t *testing.T) {
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	cases := map[string]time.Time{
		"":                     now.Add(-24 * time.Hour),
		"24h":                  now.Add(-24 * time.Hour),
		"7d":                   now.AddDate(0, 0, -7),
		"30d":                  now.AddDate(0, 0, -30),
		"2026-11-18T00:00:00Z": time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC),
	}
	for raw, want := range cases {
		got, err := parseSince(raw, 24*time.Hour, now)
		if err != nil || !got.Equal(want) {
			t.Errorf("parseSince(%q) = %v, %v; want %v", raw, got, err, want)
		}
	}
	for _, bad := range []string{"1y", "yesterday", "2027-01-01T00:00:00Z"} {
		if _, err := parseSince(bad, time.Hour, now); err == nil {
			t.Errorf("parseSince(%q) should fail", bad)
		}
	}
}

// Empty lists must serialize as [] and never null, so a client can always iterate a
// response without a guard. A program that was never polled has no scope and no history.
func TestProgramAPIEmptyListsAreArraysNotNull(t *testing.T) {
	f := newAPIFixture(t)
	handle := fmt.Sprintf("empty-%d", time.Now().UnixNano())
	id, _, err := f.pg.UpsertBountyProgram(&db.BountyProgram{Platform: programs.PlatformHackerOne, Handle: handle, Name: handle, Baseline: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM bounty_programs WHERE id = $1`, id) })

	fetch := func(path string) string {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+f.token)
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s: status %d: %s", path, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	for path, fields := range map[string][]string{
		fmt.Sprintf("/api/programs/%d", id):                    {`"scope":[]`, `"removed_scope":[]`, `"history":[]`},
		fmt.Sprintf("/api/programs/%d/history", id):            {`"events":[]`},
		fmt.Sprintf("/api/programs/%d/history?baseline=1", id): {`"events":[]`},
		fmt.Sprintf("/api/programs/%d/scope/log", id):          {`"changes":[]`},
		"/api/programs/events?kind=does_not_exist":             {`"events":[]`},
		"/api/programs?query=" + handle + "-nothing":           {`"programs":[]`},
	} {
		body := fetch(path)
		for _, want := range fields {
			if !strings.Contains(body, want) {
				t.Errorf("%s must contain %s, got %.300s", path, want, body)
			}
		}
	}
}

// "all" is the UI's no-filter value and must not be rejected as an unknown platform.
func TestNewAssetsAcceptsAllPlatformsFilter(t *testing.T) {
	f := newAPIFixture(t)
	if code := f.get("/api/programs/new-assets?since=24h&platform=all", nil); code != 200 {
		t.Fatalf("platform=all = %d, want 200", code)
	}
}
