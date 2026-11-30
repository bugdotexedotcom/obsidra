package server

import (
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"obsidra/db"
	"obsidra/programs"
)

// Hunt board API. The board answers one question: which programs are worth hunting
// right now? A program qualifies when it is accepting submissions and has assets that
// were really added inside the window. Assets that merely existed when this instance
// started tracking never count, so the board is empty rather than wrong when nothing
// changed.

// How rows are ordered: by the model's priority, or by the deterministic HuntScore.
const (
	boardRankLLM   = "llm"
	boardRankScore = "score"
)

// boardFreshAssetsPerRow caps the assets listed on each returned row.
const boardFreshAssetsPerRow = 6

func (s *Server) registerProgramBoard(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/programs/board", s.programBoard)
}

// boardRowPayload is one hunt board row: the program, the fresh scope counts that
// qualified it, its live score with reasons, and the LLM verdict when one exists.
type boardRowPayload struct {
	db.ProgramBoardRow
	Score   programs.HuntScore `json:"score"`
	Insight *programs.Insight  `json:"insight,omitempty"`
}

// boardRows computes the scored, filtered and ordered rows for a platform and window.
func (s *Server) boardRows(pg *db.DB, platform string, days int, openOnly bool) ([]boardRowPayload, scoreBaseline, error) {
	return s.boardRowsSince(pg, platform, time.Now().AddDate(0, 0, -days), openOnly)
}

// boardRowsSince is boardRows with the window start given, so a caller that also reads
// fresh assets and history can use the very same cutoff and never disagree with the
// row's own counts at the boundary.
//
// Each program is scored against the medians of its own platform, never against a
// mix. The same program therefore has the same HuntScore on the all platforms view,
// on its platform view and on its detail page, and a cached LLM verdict (whose input
// includes that score) is not invalidated by switching the view.
func (s *Server) boardRowsSince(pg *db.DB, platform string, since time.Time, openOnly bool) ([]boardRowPayload, scoreBaseline, error) {
	rows, err := pg.ProgramBoard(platform, since, 0)
	if err != nil {
		return nil, scoreBaseline{}, err
	}
	baseline := computeBaseline(rows)
	baselines := platformBaselines(rows)
	// The cutoff is computed an instant before this runs, so rounding recovers the
	// whole number of days the caller asked for.
	windowDays := int(time.Since(since).Hours()/24 + 0.5)
	out := make([]boardRowPayload, 0, len(rows))
	for _, row := range rows {
		if row.FreshScope == 0 {
			continue
		}
		if openOnly && row.SubmissionState != "open" {
			continue
		}
		in := scoreInputForRow(row, baselines[row.Platform])
		in.WindowDays = windowDays
		out = append(out, boardRowPayload{ProgramBoardRow: row, Score: programs.ComputeScore(in)})
	}
	rankBoardRows(out)
	return out, baseline, nil
}

// platformBaselines takes the medians of every platform present in the rows. A board
// for one platform lists every program on it, so these are that platform's medians.
func platformBaselines(rows []db.ProgramBoardRow) map[string]scoreBaseline {
	byPlatform := make(map[string][]db.ProgramBoardRow)
	for _, row := range rows {
		byPlatform[row.Platform] = append(byPlatform[row.Platform], row)
	}
	out := make(map[string]scoreBaseline, len(byPlatform))
	for platform, group := range byPlatform {
		out[platform] = computeBaseline(group)
	}
	return out
}

// boardRowLess orders two rows by HuntScore, then by how much is new, then by name.
func boardRowLess(a, b boardRowPayload) bool {
	if a.Score.Value != b.Score.Value {
		return a.Score.Value > b.Score.Value
	}
	if a.FreshScope != b.FreshScope {
		return a.FreshScope > b.FreshScope
	}
	return a.Name < b.Name
}

// rankBoardRows orders rows best first: HuntScore, then how much is new, then name.
func rankBoardRows(rows []boardRowPayload) {
	sort.SliceStable(rows, func(i, j int) bool { return boardRowLess(rows[i], rows[j]) })
}

// hasCurrentInsight reports whether the row carries a verdict that is still valid.
func hasCurrentInsight(row boardRowPayload) bool {
	return row.Insight != nil && !row.Insight.Stale
}

// rankBoardRowsByInsight puts rows with a current verdict first, best priority first
// (ties by HuntScore, then how much is new). Every other row, including those whose
// verdict is outdated, follows in plain HuntScore order, so a stale opinion never
// outranks a fresh one.
func rankBoardRowsByInsight(rows []boardRowPayload) {
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		currentA, currentB := hasCurrentInsight(a), hasCurrentInsight(b)
		if currentA != currentB {
			return currentA
		}
		if currentA && a.Insight.Priority != b.Insight.Priority {
			return a.Insight.Priority > b.Insight.Priority
		}
		return boardRowLess(a, b)
	})
}

// resolveBoardRank settles which ordering applies. An explicit score request is always
// honoured. The model ordering needs at least one row with a verdict, so it is the
// default only then, and asking for it when no row has one falls back to the score.
func resolveBoardRank(requested string, rows []boardRowPayload) string {
	if requested == boardRankScore {
		return boardRankScore
	}
	for _, row := range rows {
		if row.Insight != nil {
			return boardRankLLM
		}
	}
	return boardRankScore
}

// insightStale reports whether the program changed after the verdict was generated: a
// recorded change, or an asset added since. It reads two timestamps the board already
// holds, so it costs nothing per row.
func insightStale(lastChange *time.Time, newestAsset, generated time.Time) bool {
	if generated.IsZero() {
		return false
	}
	if lastChange != nil && lastChange.After(generated) {
		return true
	}
	return !newestAsset.IsZero() && newestAsset.After(generated)
}

// newestFreshAt is the most recent add among the given fresh assets.
func newestFreshAt(assets []db.FreshAsset) time.Time {
	var newest time.Time
	for _, a := range assets {
		if a.AddedAt.After(newest) {
			newest = a.AddedAt
		}
	}
	return newest
}

// boardInsights returns the latest cached insight per program for the window and
// whether an LLM profile is usable right now. Programs without an insight are simply
// absent from the map: the board never invents a verdict. A stored verdict is returned
// even when it is outdated; the caller marks it.
func (s *Server) boardInsights(programIDs []int64, days int) (map[int64]*programs.Insight, bool) {
	enabled := s.insightService().usable()
	pg := s.programsDB()
	if pg == nil || len(programIDs) == 0 {
		return nil, enabled
	}
	stored, err := pg.LatestProgramInsights(programIDs, days)
	if err != nil {
		log.Printf("[insights] reading stored insights: %v", err)
		return nil, enabled
	}
	out := make(map[int64]*programs.Insight, len(stored))
	for id, row := range stored {
		insight, err := insightFromRow(row)
		if err != nil {
			log.Printf("[insights] stored insight %d is unreadable: %v", row.ID, err)
			continue
		}
		out[id] = &insight
	}
	return out, enabled
}

// insightFromRow converts a stored row to the wire insight.
func insightFromRow(row db.ProgramInsightRow) (programs.Insight, error) {
	return programs.InsightFromStored(row.ProgramID, row.WindowDays, row.Priority, row.Verdict, row.Model, row.CreatedAt, row.Payload)
}

// programBoard ranks programs that have really-added assets inside the requested window.
func (s *Server) programBoard(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	q := r.URL.Query()
	days, _ := strconv.Atoi(q.Get("days"))
	switch days {
	case 7, 14, 30:
	default:
		days = 7
	}
	platform := strings.TrimSpace(q.Get("platform"))
	if platform != "" && !isProgramPlatform(platform) {
		writeErr(w, 400, "unknown platform")
		return
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	state := "open"
	if q.Get("state") == "all" {
		state = "all"
	}
	rank := strings.TrimSpace(q.Get("rank"))
	if rank != "" && rank != boardRankLLM && rank != boardRankScore {
		writeErr(w, 400, "unknown rank")
		return
	}

	since := time.Now().AddDate(0, 0, -days)
	out, baseline, err := s.boardRowsSince(pg, platform, since, state == "open")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	// Verdicts and fresh assets are read for every qualifying row, not only the
	// returned ones: the model ordering can lift a program that the HuntScore ordering
	// would cut off, and whether a verdict is current depends on the row's own assets.
	ids := make([]int64, 0, len(out))
	for _, row := range out {
		ids = append(ids, row.ID)
	}
	fresh, err := pg.FreshAssetsForPrograms(ids, since, boardFreshAssetsPerRow)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	insights, insightsEnabled := s.boardInsights(ids, days)
	for i := range out {
		assets := fresh[out[i].ID]
		if assets == nil {
			assets = []db.FreshAsset{}
		}
		out[i].FreshAssets = assets
		if insight := insights[out[i].ID]; insight != nil {
			insight.Stale = insightStale(out[i].LastChangeAt, newestFreshAt(assets), insight.GeneratedAt)
			out[i].Insight = insight
		}
	}

	effectiveRank := resolveBoardRank(rank, out)
	if effectiveRank == boardRankLLM {
		rankBoardRowsByInsight(out)
	}
	// total is how many programs qualify before the page cut: the page shows a window onto
	// the ranking, and a caller that reads only rows would report the page size as the answer.
	total := len(out)
	if len(out) > limit {
		out = out[:limit]
	}

	// Date provenance: an empty board is either "nothing new" or "we cannot tell",
	// and the page must not present the second as the first.
	dateQuality, trackedPrograms, qerr := pg.ProgramDateQuality(platform)
	if qerr != nil {
		dateQuality, trackedPrograms = map[string]int{}, 0
	}

	writeJSON(w, 200, map[string]any{
		"date_quality":     dateQuality,
		"tracked_programs": trackedPrograms,
		"days":             days,
		"platform":         platform,
		"state":            state,
		"rank":             effectiveRank,
		"rows":             out,
		"total":            total,
		"baseline":         map[string]any{"median_fresh_scope": baseline.medianFresh, "median_avg_bounty": baseline.medianBounty},
		"insights_enabled": insightsEnabled,
	})
}
