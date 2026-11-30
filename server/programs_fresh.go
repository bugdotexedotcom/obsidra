package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"obsidra/db"
	"obsidra/programs"
)

// What's new, live feed and scope diff API. Everything here reads dates that mean
// something: an asset is new when it has a real add date inside the window, never because
// this instance happened to read it recently.

func (s *Server) registerProgramFresh(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/programs/new-assets", s.programNewAssets)
	mux.HandleFunc("GET /api/programs/feed", s.programFeed)
	mux.HandleFunc("GET /api/programs/{id}/scope/diff", s.programScopeDiff)
	mux.HandleFunc("GET /api/programs/{id}/scope/log", s.programScopeLog)
}

// parseSince reads a window: 24h, 7d, 30d or an RFC 3339 time. An empty value is def.
func parseSince(raw string, def time.Duration, now time.Time) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return now.Add(-def), nil
	}
	switch raw {
	case "24h":
		return now.Add(-24 * time.Hour), nil
	case "7d":
		return now.AddDate(0, 0, -7), nil
	case "30d":
		return now.AddDate(0, 0, -30), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("since must be 24h, 7d, 30d or an RFC 3339 time")
	}
	if t.After(now) {
		return time.Time{}, fmt.Errorf("since is in the future")
	}
	return t, nil
}

func (s *Server) programNewAssets(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	q := r.URL.Query()
	since, err := parseSince(q.Get("since"), 24*time.Hour, time.Now())
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	platform := strings.TrimSpace(q.Get("platform"))
	// The UI's "All platforms" filter arrives as "all"; treat it as no filter so an
	// explicit all-platforms request cannot 400 the What's-new panel.
	if platform == "all" || platform == "any" {
		platform = ""
	}
	if platform != "" && !isProgramPlatform(platform) {
		writeErr(w, 400, "unknown platform")
		return
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	programID, _ := strconv.ParseInt(q.Get("program_id"), 10, 64)
	res, err := pg.NewAssets(db.NewAssetsQuery{
		Since:      since,
		Platform:   platform,
		BountyOnly: q.Get("bounty") == "1" || q.Get("bounty") == "true",
		ProgramID:  programID,
		PerProgram: 8,
		Limit:      limit,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// feedAsset is one asset in a trimmed feed payload.
type feedAsset struct {
	AssetType         string `json:"asset_type"`
	Identifier        string `json:"identifier"`
	MaxSeverity       string `json:"max_severity,omitempty"`
	EligibleForBounty bool   `json:"eligible_for_bounty"`
}

// maxFeedAssets caps the assets in one feed payload so a poll stays cheap.
const maxFeedAssets = 10

// feedEventPayload is the wire shape of one live feed item.
type feedEventPayload struct {
	ID            int64          `json:"id"`
	Kind          string         `json:"kind"`
	Summary       string         `json:"summary"`
	OccurredAt    time.Time      `json:"occurred_at"`
	ProgramID     int64          `json:"program_id"`
	ProgramHandle string         `json:"program_handle"`
	ProgramName   string         `json:"program_name"`
	Platform      string         `json:"platform"`
	Payload       map[string]any `json:"payload,omitempty"`
}

// feedKindOf maps a stored event kind onto the feed vocabulary (assets, new, reopened,
// launched), which is what clients filter and label by.
func feedKindOf(eventKind string) string {
	switch eventKind {
	case programs.EventScopeChanged:
		return "assets"
	case programs.EventFirstSeen:
		return "new"
	default:
		return eventKind
	}
}

// toFeedEvent builds a feed item: the kind in feed vocabulary, a summary that reads as a
// notification title, and a payload trimmed to what a toast needs.
func toFeedEvent(e db.ProgramFeedEvent) feedEventPayload {
	name := strings.TrimSpace(e.ProgramName)
	if name == "" {
		name = e.ProgramHandle
	}
	label := programs.PlatformLabel(e.Platform)
	out := feedEventPayload{
		ID: e.ID, Kind: feedKindOf(e.Kind), OccurredAt: e.OccurredAt,
		ProgramID: e.ProgramID, ProgramHandle: e.ProgramHandle, ProgramName: name, Platform: e.Platform,
		Summary: e.Summary,
	}
	switch e.Kind {
	case programs.EventScopeChanged:
		var raw struct {
			Added        []programs.ScopeItem `json:"added"`
			Readded      []programs.ScopeItem `json:"readded"`
			AddedCount   int                  `json:"added_count"`
			ReaddedCount int                  `json:"readded_count"`
		}
		_ = json.Unmarshal(e.Payload, &raw)
		total := raw.AddedCount + raw.ReaddedCount
		out.Summary = fmt.Sprintf("%d new %s in %s (%s)", total, plural(total, "asset", "assets"), name, label)
		assets := make([]feedAsset, 0, maxFeedAssets)
		for _, list := range [][]programs.ScopeItem{raw.Added, raw.Readded} {
			for _, item := range list {
				if len(assets) >= maxFeedAssets {
					break
				}
				assets = append(assets, feedAsset{AssetType: item.AssetType, Identifier: item.Identifier,
					MaxSeverity: item.MaxSeverity, EligibleForBounty: item.EligibleForBounty})
			}
		}
		out.Payload = map[string]any{"added_count": raw.AddedCount, "readded_count": raw.ReaddedCount, "assets": assets}
	case programs.EventFirstSeen:
		out.Summary = fmt.Sprintf("New program: %s (%s)", name, label)
	case programs.EventReopened:
		out.Summary = fmt.Sprintf("%s reopened (%s)", name, label)
	case programs.EventLaunched:
		out.Summary = fmt.Sprintf("%s launched (%s)", name, label)
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// programFeed is the live feed. The first call (after=0) returns only the newest id, so a
// client that has never run starts at "now" instead of replaying history as alerts.
func (s *Server) programFeed(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	q := r.URL.Query()
	after, _ := strconv.ParseInt(q.Get("after"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	latest, err := pg.ProgramFeedLatestID()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if after <= 0 {
		writeJSON(w, 200, map[string]any{"events": []feedEventPayload{}, "latest_id": latest})
		return
	}
	var kinds []string
	for _, k := range strings.Split(q.Get("kinds"), ",") {
		if k = strings.TrimSpace(k); k != "" {
			kinds = append(kinds, k)
		}
	}
	events, err := pg.ProgramFeed(after, limit, kinds)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]feedEventPayload, 0, len(events))
	for _, e := range events {
		out = append(out, toFeedEvent(e))
	}
	writeJSON(w, 200, map[string]any{"events": out, "latest_id": latest})
}

func (s *Server) programScopeDiff(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid program id")
		return
	}
	if _, err := pg.GetBountyProgram(id); err != nil {
		if err == db.ErrBountyProgramNotFound {
			writeErr(w, 404, "program not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	now := time.Now()
	since, err := parseSince(r.URL.Query().Get("since"), 7*24*time.Hour, now)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	diff, err := pg.ScopeDiff(id, since, now)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, diff)
}

func (s *Server) programScopeLog(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid program id")
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	change := strings.TrimSpace(q.Get("change"))
	switch change {
	case "", "added", "readded", "removed", "edited":
	default:
		writeErr(w, 400, "change must be added, readded, removed or edited")
		return
	}
	entries, err := pg.ScopeLog(id, db.ScopeLogQuery{BeforeID: before, Limit: limit, Change: change})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"changes": entries})
}
