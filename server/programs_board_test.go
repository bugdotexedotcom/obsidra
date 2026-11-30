package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"obsidra/db"
	"obsidra/programs"
)

type boardTestRow struct {
	ID               int64  `json:"id"`
	Name             string `json:"name"`
	Platform         string `json:"platform"`
	FreshScope       int    `json:"fresh_scope"`
	FreshBountyScope int    `json:"fresh_bounty_scope"`
	TotalScope       int    `json:"total_scope"`
	Score            struct {
		Value int    `json:"value"`
		Band  string `json:"band"`
	} `json:"score"`
	FreshAssets []struct {
		Identifier        string    `json:"identifier"`
		AssetType         string    `json:"asset_type"`
		MaxSeverity       string    `json:"max_severity"`
		EligibleForBounty bool      `json:"eligible_for_bounty"`
		AddedAt           time.Time `json:"added_at"`
		AddedSource       string    `json:"added_source"`
	} `json:"fresh_assets"`
	Insight *programs.Insight `json:"insight"`
}

type boardTestResponse struct {
	Days            int            `json:"days"`
	Platform        string         `json:"platform"`
	State           string         `json:"state"`
	Rank            string         `json:"rank"`
	Rows            []boardTestRow `json:"rows"`
	InsightsEnabled bool           `json:"insights_enabled"`
	// Total is how many programs qualify before the page cut; the page size must never be
	// reported as the answer.
	Total int `json:"total"`
}

// among lists, in board order, the ids of the given programs; other programs that may
// share the database are ignored.
func (r boardTestResponse) among(ids ...int64) []int64 {
	mine := make(map[int64]bool, len(ids))
	for _, id := range ids {
		mine[id] = true
	}
	var out []int64
	for _, row := range r.Rows {
		if mine[row.ID] {
			out = append(out, row.ID)
		}
	}
	return out
}

func (r boardTestResponse) row(id int64) *boardTestRow {
	for i := range r.Rows {
		if r.Rows[i].ID == id {
			return &r.Rows[i]
		}
	}
	return nil
}

func (e *insightEnv) board(platform string, days int, rank string, extra ...string) boardTestResponse {
	e.t.Helper()
	path := fmt.Sprintf("/api/programs/board?days=%d", days)
	if platform != "" {
		path += "&platform=" + platform
	}
	if rank != "" {
		path += "&rank=" + rank
	}
	limited := false
	for _, kv := range extra {
		path += "&" + kv
		limited = limited || strings.HasPrefix(kv, "limit=")
	}
	if !limited {
		path += "&limit=200"
	}
	code, raw := e.do("GET", path, nil)
	var out boardTestResponse
	e.decode(code, raw, 200, &out)
	return out
}

// skipIfOtherBoardPrograms skips a test whose assertions assume the given programs are
// the only candidates, when a shared database holds others.
func (e *insightEnv) skipIfOtherBoardPrograms(days int, ids ...int64) {
	e.t.Helper()
	rows, _, err := e.s.boardRows(e.pg, "hackerone", days, true)
	if err != nil {
		e.t.Fatal(err)
	}
	mine := make(map[int64]bool, len(ids))
	for _, id := range ids {
		mine[id] = true
	}
	for _, row := range rows {
		if !mine[row.ID] {
			e.t.Skip("the database holds other programs with new assets, which would compete with this test's programs")
		}
	}
}

// storeInsight writes a verdict straight to the store, as an earlier run would have.
func storeInsight(t *testing.T, pg *db.DB, programID int64, days, priority int, hash string) {
	t.Helper()
	payload, err := programs.Insight{Summary: fmt.Sprintf("verdict %s", hash), Reasons: []string{"r"}}.StoredPayload()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := pg.SaveProgramInsight(db.ProgramInsightRow{
		ProgramID: programID, WindowDays: days, InputHash: hash, Model: "stored-model", ProfileName: "stored-profile",
		Priority: priority, Verdict: programs.VerdictForPriority(priority), Payload: payload,
	}, true); err != nil {
		t.Fatal(err)
	}
}

// seedGraded seeds three programs whose HuntScore order is a > b > c, because they
// have 3, 2 and 1 really added assets and are otherwise identical.
func seedGraded(t *testing.T, pg *db.DB, slug string) (a, b, c int64) {
	t.Helper()
	ids := make([]int64, 3)
	for i, count := range []int{3, 2, 1} {
		spec := programSeed{slug: fmt.Sprintf("%s-%c", slug, 'a'+i), bounties: true}
		for j := 0; j < count; j++ {
			spec.assets = append(spec.assets, freshAsset(fmt.Sprintf("h%d.%s%d.test", j, slug, i), "high", time.Duration(j+2)*time.Hour))
		}
		ids[i], _ = seedInsightProgram(t, pg, spec)
	}
	return ids[0], ids[1], ids[2]
}

func TestBoardWithoutInsights(t *testing.T) {
	env := newInsightEnv(t)
	a, b, c := seedGraded(t, env.pg, "plain")
	env.skipIfOtherBoardPrograms(7, a, b, c)

	board := env.board("hackerone", 7, "")
	if board.Rank != "score" {
		t.Fatalf("rank = %q, want score when no row has a verdict", board.Rank)
	}
	if !board.InsightsEnabled || board.Days != 7 || board.Platform != "hackerone" || board.State != "open" {
		t.Fatalf("board header = %+v", board)
	}
	if got := board.among(c, a, b); fmt.Sprint(got) != fmt.Sprint([]int64{a, b, c}) {
		t.Fatalf("order = %v, want HuntScore order %v", got, []int64{a, b, c})
	}
	for _, id := range []int64{a, b, c} {
		row := board.row(id)
		if row.Insight != nil {
			t.Errorf("program %d carries a verdict nobody generated", id)
		}
		if len(row.FreshAssets) == 0 {
			t.Errorf("program %d lists no fresh assets", id)
		}
	}

	// The wire row omits the insight key entirely, and keeps the documented top level.
	code, raw := env.do("GET", "/api/programs/board?days=7&platform=hackerone", nil)
	if code != 200 {
		t.Fatal(code)
	}
	var generic struct {
		Rows []map[string]json.RawMessage `json:"rows"`
	}
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	for _, row := range generic.Rows {
		if _, has := row["insight"]; has {
			t.Fatal("a row without a verdict must omit the insight key")
		}
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"days", "platform", "state", "rank", "rows", "baseline", "insights_enabled"} {
		if _, ok := top[key]; !ok {
			t.Errorf("board response lacks %q", key)
		}
	}
}

func TestBoardOrdersByModelPriorityWhenInsightsExist(t *testing.T) {
	env := newInsightEnv(t)
	a, b, c := seedGraded(t, env.pg, "llmrank")
	storeInsight(t, env.pg, c, 7, 90, "c-hash")
	storeInsight(t, env.pg, b, 7, 40, "b-hash")

	board := env.board("hackerone", 7, "")
	if board.Rank != "llm" {
		t.Fatalf("rank = %q, want llm by default once a verdict exists", board.Rank)
	}
	// c (90) and b (40) have verdicts and lead; a has none and follows by HuntScore.
	if got := board.among(a, b, c); fmt.Sprint(got) != fmt.Sprint([]int64{c, b, a}) {
		t.Fatalf("llm order = %v, want %v", got, []int64{c, b, a})
	}
	if row := board.row(c); row.Insight == nil || row.Insight.Priority != 90 || row.Insight.Verdict != programs.VerdictHuntNow || row.Insight.Stale || row.Insight.Model != "stored-model" {
		t.Fatalf("row c insight = %+v", row.Insight)
	}
	if board.row(a).Insight != nil {
		t.Fatal("program a has no verdict")
	}

	explicit := env.board("hackerone", 7, "llm")
	if fmt.Sprint(explicit.among(a, b, c)) != fmt.Sprint(board.among(a, b, c)) || explicit.Rank != "llm" {
		t.Fatalf("rank=llm = %v (%s)", explicit.among(a, b, c), explicit.Rank)
	}

	byScore := env.board("hackerone", 7, "score")
	if byScore.Rank != "score" {
		t.Fatalf("rank = %q", byScore.Rank)
	}
	if got := byScore.among(a, b, c); fmt.Sprint(got) != fmt.Sprint([]int64{a, b, c}) {
		t.Fatalf("score order = %v, want %v", got, []int64{a, b, c})
	}
	if byScore.row(c).Insight == nil {
		t.Fatal("the score ordering must still carry each row's verdict")
	}
}

func TestBoardStaleVerdictIsReturnedButNeverOutranksACurrentOne(t *testing.T) {
	env := newInsightEnv(t)
	a, b, c := seedGraded(t, env.pg, "stale")
	storeInsight(t, env.pg, c, 7, 99, "c-hash")
	storeInsight(t, env.pg, b, 7, 40, "b-hash")
	time.Sleep(15 * time.Millisecond)
	if _, err := env.pg.Exec(`UPDATE bounty_programs SET last_change_at = now() WHERE id = $1`, c); err != nil {
		t.Fatal(err)
	}

	board := env.board("hackerone", 7, "")
	if board.Rank != "llm" {
		t.Fatalf("rank = %q", board.Rank)
	}
	if got := board.among(a, b, c); fmt.Sprint(got) != fmt.Sprint([]int64{b, a, c}) {
		t.Fatalf("order = %v, want the one current verdict first, then HuntScore order %v", got, []int64{b, a, c})
	}
	if row := board.row(c); row.Insight == nil || !row.Insight.Stale || row.Insight.Priority != 99 {
		t.Fatalf("the outdated verdict must still be returned and marked stale: %+v", row.Insight)
	}
	if board.row(b).Insight.Stale {
		t.Fatal("b has not changed since its verdict")
	}

	// A new asset added after generation outdates a verdict too.
	addAsset(t, env.pg, b, freshAsset("later.stale.test", "low", time.Millisecond))
	board = env.board("hackerone", 7, "")
	if !board.row(b).Insight.Stale {
		t.Fatal("an asset added after the verdict must mark it stale")
	}
	// b now has as many new assets as a, so a and b tie on score and then on name, and
	// c's outdated priority of 99 gets it nothing.
	if got := board.among(a, b, c); fmt.Sprint(got) != fmt.Sprint([]int64{a, b, c}) {
		t.Fatalf("with no current verdict left the order must follow HuntScore, got %v want %v", got, []int64{a, b, c})
	}
}

func TestBoardRankFallsBackToScoreWithoutAnyVerdict(t *testing.T) {
	env := newInsightEnv(t)
	a, b, c := seedGraded(t, env.pg, "fallback")
	env.skipIfOtherBoardPrograms(7, a, b, c)
	board := env.board("hackerone", 7, "llm")
	if board.Rank != "score" {
		t.Fatalf("rank = %q, want the effective ordering (score) when no row has a verdict", board.Rank)
	}
	if got := board.among(a, b, c); fmt.Sprint(got) != fmt.Sprint([]int64{a, b, c}) {
		t.Fatalf("order = %v", got)
	}
}

func TestBoardModelOrderingAppliesBeforeTheLimit(t *testing.T) {
	env := newInsightEnv(t)
	a, b, c := seedGraded(t, env.pg, "limit")
	env.skipIfOtherBoardPrograms(7, a, b, c)
	storeInsight(t, env.pg, c, 7, 95, "c-hash")

	board := env.board("hackerone", 7, "", "limit=1")
	if len(board.Rows) != 1 || board.Rows[0].ID != c {
		t.Fatalf("rows = %+v, want only program c (lowest HuntScore, best verdict)", board.Rows)
	}
	byScore := env.board("hackerone", 7, "score", "limit=1")
	if len(byScore.Rows) != 1 || byScore.Rows[0].ID != a {
		t.Fatalf("by score rows = %+v, want only program a", byScore.Rows)
	}
}

// TestBoardReportsTotalBeyondThePage: a limit is a page, not an answer. The payload must say
// how many programs qualify so the page does not print the page size as the count.
func TestBoardReportsTotalBeyondThePage(t *testing.T) {
	env := newInsightEnv(t)
	a, b, c := seedGraded(t, env.pg, "total")
	env.skipIfOtherBoardPrograms(7, a, b, c)

	full := env.board("hackerone", 7, "", "")
	page := env.board("hackerone", 7, "", "limit=1")
	if page.Total < len(full.Rows) {
		t.Fatalf("total = %d, want at least the %d qualifying rows", page.Total, len(full.Rows))
	}
	if len(page.Rows) != 1 {
		t.Fatalf("page rows = %d, want the limit of 1", len(page.Rows))
	}
	if page.Total == len(page.Rows) && len(full.Rows) > 1 {
		t.Fatalf("total = %d equals the page size, so the page would report the limit as the count", page.Total)
	}
}

func TestBoardRejectsAnUnknownRank(t *testing.T) {
	env := newInsightEnv(t)
	if code, raw := env.do("GET", "/api/programs/board?rank=bogus", nil); code != 400 || !strings.Contains(string(raw), "unknown rank") {
		t.Fatalf("%d %s", code, raw)
	}
}

func TestBoardInsightsEnabledFollowsTheProviderButStoredVerdictsStay(t *testing.T) {
	env := newInsightEnv(t)
	_, b, _ := seedGraded(t, env.pg, "enabled")
	storeInsight(t, env.pg, b, 7, 70, "b-hash")
	env.svc.resolveHook = func() (insightProvider, error) {
		return insightProvider{}, insightUnavailable{"No LLM profile is active."}
	}
	board := env.board("hackerone", 7, "")
	if board.InsightsEnabled {
		t.Fatal("insights_enabled must be false without a usable model")
	}
	if board.row(b).Insight == nil || board.Rank != "llm" {
		t.Fatalf("a stored verdict must still be shown and ordered: rank=%s insight=%+v", board.Rank, board.row(b).Insight)
	}
}

func TestBoardListsOnlyReallyAddedAssetsNewestFirstAndCapped(t *testing.T) {
	env := newInsightEnv(t)
	spec := programSeed{slug: "assets", bounties: true, assets: []seedAsset{
		{assetType: "URL", identifier: "baseline.assets.test", bounty: true},
	}}
	for i := 0; i < 8; i++ {
		spec.assets = append(spec.assets, freshAsset(fmt.Sprintf("n%d.assets.test", i), "medium", time.Duration(i+1)*time.Hour))
	}
	id, _ := seedInsightProgram(t, env.pg, spec)

	row := env.board("hackerone", 7, "").row(id)
	if row == nil {
		t.Fatal("program missing from the board")
	}
	if row.FreshScope != 8 || row.TotalScope != 9 {
		t.Fatalf("fresh/total = %d/%d, want 8/9: the baseline asset is never new", row.FreshScope, row.TotalScope)
	}
	if len(row.FreshAssets) != boardFreshAssetsPerRow {
		t.Fatalf("listed %d assets, want the cap of %d", len(row.FreshAssets), boardFreshAssetsPerRow)
	}
	for i, a := range row.FreshAssets {
		if a.Identifier != fmt.Sprintf("n%d.assets.test", i) {
			t.Fatalf("asset %d = %s, want newest first", i, a.Identifier)
		}
		if a.AddedSource != "platform" || a.AddedAt.IsZero() {
			t.Fatalf("asset %+v lost its provenance", a)
		}
	}
}

func TestBoardScoresEachProgramAgainstItsOwnPlatform(t *testing.T) {
	env := newInsightEnv(t)
	seedOn := func(platform, slug string, count int) int64 {
		var id int64
		handle := fmt.Sprintf("%s-%d", slug, time.Now().UnixNano())
		if err := env.pg.QueryRow(`INSERT INTO bounty_programs (platform, handle, name, submission_state, offers_bounties, open_scope)
			VALUES ($1, $2, $3, 'open', true, true) RETURNING id`, platform, handle, "Platform "+slug).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = env.pg.Exec(`DELETE FROM bounty_programs WHERE id = $1`, id) })
		for i := 0; i < count; i++ {
			addAsset(t, env.pg, id, freshAsset(fmt.Sprintf("a%d.%s.test", i, slug), "high", time.Duration(i+1)*time.Hour))
		}
		return id
	}
	// One platform has big programs, the other small ones, so a mixed median differs
	// from each platform's own.
	var h1 []int64
	for i := 0; i < 3; i++ {
		h1 = append(h1, seedOn("hackerone", fmt.Sprintf("big%d", i), 9))
	}
	var hp []int64
	for i := 0; i < 3; i++ {
		hp = append(hp, seedOn("hackenproof", fmt.Sprintf("small%d", i), 1))
	}

	all := env.board("", 7, "")
	h1View := env.board("hackerone", 7, "")
	hpView := env.board("hackenproof", 7, "")
	for _, id := range h1 {
		if all.row(id) == nil || h1View.row(id) == nil || all.row(id).Score.Value != h1View.row(id).Score.Value {
			t.Fatalf("hackerone program %d: all view %+v vs platform view %+v", id, all.row(id), h1View.row(id))
		}
	}
	for _, id := range hp {
		if all.row(id) == nil || hpView.row(id) == nil || all.row(id).Score.Value != hpView.row(id).Score.Value {
			t.Fatalf("hackenproof program %d: all view %+v vs platform view %+v", id, all.row(id), hpView.row(id))
		}
	}
}

func TestInsightInputIsTheSameFromAnyBoardView(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("viewhash"))
	since := time.Now().AddDate(0, 0, -7)
	hashFrom := func(platform string) string {
		rows, _, err := env.s.boardRowsSince(env.pg, platform, since, true)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if row.ID == id {
				cands, err := env.svc.candidatesFor(env.pg, []boardRowPayload{row}, 7, since)
				if err != nil {
					t.Fatal(err)
				}
				return cands[0].hash
			}
		}
		t.Fatal("program not on the board")
		return ""
	}
	if hashFrom("") != hashFrom("hackerone") {
		t.Fatal("the model input hash depends on which board view selected the program, so views would invalidate each other's verdicts")
	}
}

func TestResolveBoardRank(t *testing.T) {
	with := boardRowPayload{Insight: &programs.Insight{}}
	without := boardRowPayload{}
	for name, tc := range map[string]struct {
		requested string
		rows      []boardRowPayload
		want      string
	}{
		"default with a verdict":    {"", []boardRowPayload{without, with}, boardRankLLM},
		"default without verdicts":  {"", []boardRowPayload{without}, boardRankScore},
		"default on an empty board": {"", nil, boardRankScore},
		"llm with a verdict":        {"llm", []boardRowPayload{with}, boardRankLLM},
		"llm without verdicts":      {"llm", []boardRowPayload{without}, boardRankScore},
		"score is always honoured":  {"score", []boardRowPayload{with}, boardRankScore},
	} {
		if got := resolveBoardRank(tc.requested, tc.rows); got != tc.want {
			t.Errorf("%s: resolveBoardRank(%q) = %s, want %s", name, tc.requested, got, tc.want)
		}
	}
}

func TestInsightStale(t *testing.T) {
	generated := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	earlier, later := generated.Add(-time.Hour), generated.Add(time.Hour)
	for name, tc := range map[string]struct {
		change *time.Time
		asset  time.Time
		want   bool
	}{
		"no change at all":           {nil, time.Time{}, false},
		"change before generation":   {&earlier, time.Time{}, false},
		"change after generation":    {&later, time.Time{}, true},
		"change at the same instant": {&generated, time.Time{}, false},
		"asset before generation":    {nil, earlier, false},
		"asset after generation":     {nil, later, true},
		"old change but new asset":   {&earlier, later, true},
		"new change but old asset":   {&later, earlier, true},
	} {
		if got := insightStale(tc.change, tc.asset, generated); got != tc.want {
			t.Errorf("%s: insightStale = %v, want %v", name, got, tc.want)
		}
	}
	if insightStale(&later, later, time.Time{}) {
		t.Error("a verdict without a generation time cannot be judged stale")
	}
}

func TestNewestFreshAt(t *testing.T) {
	base := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	if !newestFreshAt(nil).IsZero() {
		t.Fatal("no assets, no newest time")
	}
	got := newestFreshAt([]db.FreshAsset{{AddedAt: base}, {AddedAt: base.Add(5 * time.Hour)}, {AddedAt: base.Add(time.Hour)}})
	if !got.Equal(base.Add(5 * time.Hour)) {
		t.Fatalf("newest = %s", got)
	}
}

func TestRankBoardRowsByInsightTieBreaks(t *testing.T) {
	mk := func(name string, score, fresh int, insight *programs.Insight) boardRowPayload {
		row := boardRowPayload{Insight: insight}
		row.Name, row.FreshScope = name, fresh
		row.Score.Value = score
		return row
	}
	current := func(priority int) *programs.Insight { return &programs.Insight{Priority: priority} }
	stale := func(priority int) *programs.Insight { return &programs.Insight{Priority: priority, Stale: true} }

	rows := []boardRowPayload{
		mk("plain-high", 90, 5, nil),
		mk("stale-top", 80, 5, stale(99)),
		mk("tie-b", 50, 3, current(70)),
		mk("tie-a", 50, 3, current(70)),
		mk("tie-fresh", 50, 9, current(70)),
		mk("tie-score", 60, 1, current(70)),
		mk("best", 10, 1, current(88)),
		mk("plain-low", 20, 2, nil),
	}
	rankBoardRowsByInsight(rows)
	var got []string
	for _, row := range rows {
		got = append(got, row.Name)
	}
	want := "best,tie-score,tie-fresh,tie-a,tie-b,plain-high,stale-top,plain-low"
	if strings.Join(got, ",") != want {
		t.Fatalf("order = %s\nwant    %s", strings.Join(got, ","), want)
	}
}
