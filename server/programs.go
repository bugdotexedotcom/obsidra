package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"obsidra/db"
	"obsidra/programs"
)

// decodeProgramRequest reads a bounded JSON body. Program requests are small
// (credentials, a company link); 1 MiB is a generous ceiling.
func decodeProgramRequest(r *http.Request, dst any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(dst)
}

// Bounty program API. The poller (server/programpoll.go) fills the tables; these
// handlers read them for the Programs page, the hunt board and the history feed,
// and manage the per-platform credentials.
//
// Credentials are write-only over HTTP: GET returns the account name and whether
// a token is stored, never the token itself.

// registerPrograms wires the bounty program routes.
func (s *Server) registerPrograms(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/programs", s.listPrograms)
	mux.HandleFunc("GET /api/programs/config", s.programConfig)
	mux.HandleFunc("PUT /api/programs/credentials", s.saveProgramCredentials)
	mux.HandleFunc("DELETE /api/programs/credentials", s.clearProgramCredentials)
	mux.HandleFunc("POST /api/programs/poll", s.triggerProgramPoll)
	s.registerProgramFresh(mux)
	s.registerProgramBoard(mux)
	s.registerProgramInsights(mux)
	mux.HandleFunc("GET /api/programs/events", s.programEventFeed)
	mux.HandleFunc("GET /api/programs/{id}", s.getProgram)
	mux.HandleFunc("GET /api/programs/{id}/history", s.programHistory)
	mux.HandleFunc("GET /api/programs/{id}/stats", s.programStats)
	mux.HandleFunc("POST /api/programs/{id}/company", s.linkProgramCompany)
	mux.HandleFunc("POST /api/programs/{id}/company/refresh", s.refreshProgramCompanySnapshot)
	mux.HandleFunc("POST /api/programs/{id}/refresh", s.refreshProgram)
	mux.HandleFunc("POST /api/programs/backfill-dates", s.backfillProgramDates)
}

func (s *Server) programsDB() *db.DB {
	if s.m == nil {
		return nil
	}
	return s.m.pg
}

// programPayload is the wire shape of one program. The stored policy is left out
// of the struct (json:"-") and only shipped by the program detail endpoint.
type programPayload struct {
	db.BountyProgram
	Score *programs.HuntScore `json:"score,omitempty"`
	// ScopeTotal counts active assets. FreshScope counts those really added in the last
	// 7 days; NewestAssetAt is the latest real add. None of them reads first_seen_at.
	ScopeTotal    int        `json:"scope_total"`
	FreshScope    int        `json:"fresh_scope"`
	NewestAssetAt *time.Time `json:"newest_asset_at"`
}

// withScopeAggregates fills the scope counts of a page of programs with one query.
func (s *Server) withScopeAggregates(pg *db.DB, list []db.BountyProgram) ([]programPayload, error) {
	ids := make([]int64, 0, len(list))
	for _, p := range list {
		ids = append(ids, p.ID)
	}
	agg, err := pg.ProgramScopeAggregates(ids, time.Now().AddDate(0, 0, -7))
	if err != nil {
		return nil, err
	}
	out := make([]programPayload, 0, len(list))
	for _, p := range list {
		a := agg[p.ID]
		out = append(out, programPayload{BountyProgram: p, Score: storedScore(p),
			ScopeTotal: a.Total, FreshScope: a.Fresh, NewestAssetAt: a.NewestAt})
	}
	return out, nil
}

func (s *Server) pollStatePayload() map[string]any {
	out := map[string]any{}
	pg := s.programsDB()
	if pg == nil {
		return out
	}
	busy := s.programPoller != nil && s.programPoller.Busy()
	for _, platform := range programPlatforms {
		st, err := pg.GetProgramPollState(platform)
		if err != nil {
			continue
		}
		user, _, configured := s.programCredentials(platform)
		st.CredentialHint = user
		// running: a round has started and not finished. Bounded by a generous window so
		// a row left behind by a crash cannot look like an eternal poll.
		running := false
		if st.LastStartedAt != nil {
			overdue := 30 * time.Minute
			if st.PollIntervalSeconds > 0 {
				if d := 2 * time.Duration(st.PollIntervalSeconds) * time.Second; d > overdue {
					overdue = d
				}
			}
			running = st.LastFinishedAt == nil && time.Since(*st.LastStartedAt) < overdue
		}
		out[platform] = map[string]any{
			"platform":              platform,
			"running":               running,
			"configured":            configured,
			"username":              user,
			"poll":                  st,
			"busy":                  busy,
			"accepts_invitations":   false, // HackerOne's hacker API has no invitation endpoint
			"platform_display_name": platformDisplayName(platform),
		}
	}
	return out
}

func platformDisplayName(platform string) string {
	switch platform {
	case programs.PlatformHackerOne:
		return "HackerOne"
	case programs.PlatformHackenProof:
		return "HackenProof"
	case programs.PlatformBugcrowd:
		return "Bugcrowd"
	default:
		return platform
	}
}

// programCredentials reads the stored credentials. Kept next to the poller's own
// reader so both always agree on the setting keys.
func (s *Server) programCredentials(platform string) (user, token string, configured bool) {
	pg := s.programsDB()
	if pg == nil {
		return "", "", false
	}
	switch platform {
	case programs.PlatformHackerOne:
		u, _, _ := pg.GetSetting(settingProgramsH1User)
		t, _, _ := pg.GetSetting(settingProgramsH1Token)
		return strings.TrimSpace(u), strings.TrimSpace(t), strings.TrimSpace(u) != "" && strings.TrimSpace(t) != ""
	case programs.PlatformHackenProof:
		// HackenProof program data is public, so polling needs no credential. The
		// MCP row, when present, only backs up pages that cannot be parsed.
		m, err := s.findMCPByName(hackenProofMCPName)
		if err != nil || m == nil || !m.Enabled {
			return "public program pages", "", true
		}
		return "public program pages, " + hackenProofMCPName + " MCP fallback", "", true
	case programs.PlatformBugcrowd:
		apiToken, _, _ := pg.GetSetting(settingProgramsBugcrowdAPIToken)
		session, _, _ := pg.GetSetting(settingProgramsBugcrowdSession)
		label, _, _ := pg.GetSetting(settingProgramsBugcrowdLabel)
		publicOnly, _, _ := pg.GetSetting(settingProgramsBugcrowdPublicOnly)
		apiToken, session, label = strings.TrimSpace(apiToken), strings.TrimSpace(session), strings.TrimSpace(label)
		hint := label
		switch {
		case hint != "":
		case apiToken != "":
			hint = "Hacker API token"
		case session != "":
			hint = "session cookie"
		case strings.TrimSpace(publicOnly) == "1":
			hint = "public programs"
		}
		return hint, apiToken, apiToken != "" || session != "" || strings.TrimSpace(publicOnly) == "1"
	default:
		return "", "", false
	}
}

// listPrograms returns the program inventory plus the poll state and counts the
// Programs page header shows.
func (s *Server) listPrograms(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	filter := db.ProgramFilter{
		Platform:        strings.TrimSpace(q.Get("platform")),
		Query:           strings.TrimSpace(q.Get("query")),
		SubmissionState: strings.TrimSpace(q.Get("state")),
		BountiesOnly:    q.Get("bounties") == "1" || q.Get("bounties") == "true",
		LinkedOnly:      q.Get("linked") == "1" || q.Get("linked") == "true",
		FreshOnly:       q.Get("fresh") == "1" || q.Get("fresh") == "true",
		Sort:            strings.TrimSpace(q.Get("sort")),
		Limit:           limit,
		Offset:          offset,
	}
	if filter.Platform != "" && !isProgramPlatform(filter.Platform) {
		writeErr(w, 400, "unknown platform")
		return
	}
	list, err := pg.ListBountyPrograms(filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	counts, err := pg.ProgramCounts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out, err := s.withScopeAggregates(pg, list)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"programs":  out,
		"counts":    counts,
		"poll":      s.pollStatePayload(),
		"platforms": programPlatforms,
	})
}

func isProgramPlatform(platform string) bool {
	for _, known := range programPlatforms {
		if known == platform {
			return true
		}
	}
	return false
}

// storedScore rebuilds the factor breakdown from the persisted JSON so list rows
// can show the same reasons as the detail page.
func storedScore(p db.BountyProgram) *programs.HuntScore {
	if p.HuntScore == nil {
		return nil
	}
	score := programs.HuntScore{Value: *p.HuntScore, Band: programs.ScoreBand(*p.HuntScore)}
	if len(p.HuntScoreFactors) > 0 {
		var factors []programs.ScoreFactor
		if err := json.Unmarshal(p.HuntScoreFactors, &factors); err == nil {
			score.Factors = factors
		}
	}
	return &score
}

// programConfig returns the per-platform credential and poll status.
func (s *Server) programConfig(w http.ResponseWriter, r *http.Request) {
	if s.programsDB() == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	writeJSON(w, 200, map[string]any{"poll": s.pollStatePayload()})
}

// saveProgramCredentials stores the account name and API token, then schedules a
// poll immediately so the operator sees data without waiting for the next tick.
func (s *Server) saveProgramCredentials(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		Platform   string `json:"platform"`
		Username   string `json:"username"`
		Token      string `json:"token"`
		APIToken   string `json:"api_token"`
		PublicOnly bool   `json:"public_only"`
	}
	if err := decodeProgramRequest(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	platform := strings.TrimSpace(req.Platform)
	username := strings.TrimSpace(req.Username)
	token := strings.TrimSpace(req.Token)
	if !isProgramPlatform(platform) {
		writeErr(w, 400, "unknown platform")
		return
	}
	if platform == programs.PlatformHackenProof {
		writeErr(w, 400, "HackenProof is configured as an MCP server under System > MCP, not with a username and token")
		return
	}
	if platform == programs.PlatformBugcrowd {
		apiToken, err := programs.NormalizeBugcrowdAPIToken(req.APIToken)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		session, err := normalizeBugcrowdCredential(req.Token)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		existingAPI, _, _ := pg.GetSetting(settingProgramsBugcrowdAPIToken)
		existingSession, _, _ := pg.GetSetting(settingProgramsBugcrowdSession)
		if apiToken == "" && session == "" && !req.PublicOnly {
			// Blank credential fields mean "keep what is stored" so the
			// operator can rename the label without re-pasting secrets.
			if strings.TrimSpace(existingAPI) == "" && strings.TrimSpace(existingSession) == "" {
				writeErr(w, 400, "an API token, a session cookie (token), or public_only is required")
				return
			}
			apiToken = strings.TrimSpace(existingAPI)
			session = strings.TrimSpace(existingSession)
		}
		publicOnly := ""
		if req.PublicOnly {
			publicOnly = "1"
			apiToken, session = "", ""
		} else if apiToken == "" && session != "" {
			// Entering only a legacy session switches back to the web path.
			apiToken = ""
		} else if apiToken != "" && session == "" {
			// The API token is authoritative, but an existing legacy session
			// still adds invitations and public stats. Keep it when the
			// operator left the session field blank (the UI's "leave blank to
			// keep the stored value" contract).
			if strings.TrimSpace(existingSession) != "" && strings.TrimSpace(req.Token) == "" {
				session = strings.TrimSpace(existingSession)
			}
		}
		if err := pg.SetSetting(settingProgramsBugcrowdAPIToken, apiToken); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if err := pg.SetSetting(settingProgramsBugcrowdSession, session); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if err := pg.SetSetting(settingProgramsBugcrowdLabel, username); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if err := pg.SetSetting(settingProgramsBugcrowdPublicOnly, publicOnly); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		hint := username
		switch {
		case hint != "":
		case apiToken != "":
			hint = "Hacker API token"
		case session != "":
			hint = "session cookie"
		default:
			hint = "public programs"
		}
		st, _ := pg.GetProgramPollState(platform)
		st.CredentialHint = hint
		// The stored expiry described the previous cookie; the next session check
		// records the new one.
		st.CredentialExpiresAt = nil
		now := time.Now()
		st.NextPollAt = &now
		if err := pg.SaveProgramPollState(st); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		started := false
		if s.programPoller != nil {
			started = s.programPoller.Trigger(platform)
		}
		writeJSON(w, 200, map[string]any{"ok": true, "poll_started": started, "poll": s.pollStatePayload()})
		return
	}
	if username == "" || token == "" {
		writeErr(w, 400, "username and token are required")
		return
	}
	switch platform {
	case programs.PlatformHackerOne:
		if err := pg.SetSetting(settingProgramsH1User, username); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if err := pg.SetSetting(settingProgramsH1Token, token); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	st, _ := pg.GetProgramPollState(platform)
	st.CredentialHint = username
	now := time.Now()
	st.NextPollAt = &now
	if err := pg.SaveProgramPollState(st); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	started := false
	if s.programPoller != nil {
		started = s.programPoller.Trigger(platform)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "poll_started": started, "poll": s.pollStatePayload()})
}

// clearProgramCredentials forgets the stored credentials for a platform.
func (s *Server) clearProgramCredentials(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	platform := strings.TrimSpace(r.URL.Query().Get("platform"))
	if !isProgramPlatform(platform) {
		writeErr(w, 400, "unknown platform")
		return
	}
	if platform == programs.PlatformHackenProof {
		writeErr(w, 400, "HackenProof is configured as an MCP server under System > MCP; remove or disable it there instead")
		return
	}
	if platform == programs.PlatformBugcrowd {
		for _, key := range []string{
			settingProgramsBugcrowdAPIToken, settingProgramsBugcrowdSession, settingProgramsBugcrowdLabel, settingProgramsBugcrowdPublicOnly,
		} {
			if err := pg.SetSetting(key, ""); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		}
	}
	switch platform {
	case programs.PlatformHackerOne:
		if err := pg.SetSetting(settingProgramsH1User, ""); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if err := pg.SetSetting(settingProgramsH1Token, ""); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	st, _ := pg.GetProgramPollState(platform)
	st.CredentialHint = ""
	st.CredentialExpiresAt = nil
	st.NextPollAt = nil
	if err := pg.SaveProgramPollState(st); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "poll": s.pollStatePayload()})
}

// triggerProgramPoll starts a poll round now. 409 while one is already running.
func (s *Server) triggerProgramPoll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Platform string `json:"platform"`
	}
	_ = decodeProgramRequest(r, &req)
	platform := strings.TrimSpace(req.Platform)
	if platform == "" {
		platform = programs.PlatformHackerOne
	}
	if !isProgramPlatform(platform) {
		writeErr(w, 400, "unknown platform")
		return
	}
	if s.programPoller == nil {
		writeErr(w, 503, "program poller unavailable")
		return
	}
	if !s.programPoller.Trigger(platform) {
		writeErr(w, 409, "a poll is already running")
		return
	}
	writeJSON(w, 202, map[string]any{"started": true, "platform": platform})
}

// programEventFeed returns the global history across every program.
func (s *Server) programEventFeed(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	platform := strings.TrimSpace(r.URL.Query().Get("platform"))
	events, err := pg.ListRecentProgramEvents(limit, before, kind, platform)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"events": events})
}

// getProgram returns one program with its active scope, recent history and a live
// score.
func (s *Server) getProgram(w http.ResponseWriter, r *http.Request) {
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
	program, err := pg.GetBountyProgram(id)
	if err != nil {
		if err == db.ErrBountyProgramNotFound {
			writeErr(w, 404, "program not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	scope, err := pg.ListProgramScope(id, false)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	events, err := pg.ListProgramEvents(id, 30, 0, "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	removed, err := pg.RecentlyRemovedScope(id, time.Now().AddDate(0, 0, -30), 100)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	agg, err := pg.ProgramScopeAggregates([]int64{id}, time.Now().AddDate(0, 0, -7))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Live score from the program's own fresh counts, compared against its platform
	// so the number matches the hunt board.
	var score programs.HuntScore
	if rows, err := pg.ProgramBoard(program.Platform, time.Now().AddDate(0, 0, -7), 0); err == nil {
		baseline := computeBaseline(rows)
		for _, row := range rows {
			if row.ID == id {
				score = programs.ComputeScore(scoreInputForRow(row, baseline))
				break
			}
		}
	}
	company := map[string]any(nil)
	if program.CompanyID != nil {
		if cs := s.companyStore(); cs != nil {
			if c, err := cs.GetCompany(*program.CompanyID); err == nil && c != nil {
				company = map[string]any{"id": c.ID, "name": c.Name}
			}
		}
	}
	writeJSON(w, 200, map[string]any{
		"program": programPayload{BountyProgram: *program, Score: &score,
			ScopeTotal: agg[id].Total, FreshScope: agg[id].Fresh, NewestAssetAt: agg[id].NewestAt},
		"report_policy":  program.Policy,
		"scope":          scope,
		"removed_scope":  removed,
		"history":        events,
		"company":        company,
		"platform_label": platformDisplayName(program.Platform),
	})
}

// programHistory pages one program's history.
func (s *Server) programHistory(w http.ResponseWriter, r *http.Request) {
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
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	includeBaseline := r.URL.Query().Get("baseline") == "1" || r.URL.Query().Get("baseline") == "true"
	events, err := pg.QueryProgramEvents(id, db.ProgramEventQuery{
		Limit: limit, BeforeID: before, Kind: kind, IncludeBaseline: includeBaseline,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"events": events})
}

// programStats returns the captured stats series for the charts.
func (s *Server) programStats(w http.ResponseWriter, r *http.Request) {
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
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	series, err := pg.ProgramStatsSeries(id, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"series": series})
}

// linkProgramCompany links a program to a company and optionally imports the
// program's current scope as company scope rules, so a hunt can target it.
func (s *Server) linkProgramCompany(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	cs := s.companyStore()
	if pg == nil || cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid program id")
		return
	}
	var req struct {
		CompanyID   *int64 `json:"company_id"`
		CreateName  string `json:"create_name"`
		ImportScope bool   `json:"import_scope"`
	}
	if err := decodeProgramRequest(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	program, err := pg.GetBountyProgram(id)
	if err != nil {
		if err == db.ErrBountyProgramNotFound {
			writeErr(w, 404, "program not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	scopeRows, err := pg.ListProgramScope(id, false)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	inputs, skipped := programScopeToCompanyInputs(scopeRows)
	reason := "imported from " + platformDisplayName(program.Platform) + " program " + program.Handle

	var companyID int64
	switch {
	case strings.TrimSpace(req.CreateName) != "":
		createdID, added, skippedCount, invalid, errs, err := cs.CreateCompanyWithScope(
			strings.TrimSpace(req.CreateName), "", inputs, reason)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if err := pg.SetProgramCompany(id, &createdID); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		snapshotScope, policyHash, err := s.snapshotProgramCompany(program, createdID, scopeRows)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if err := pg.DeleteOtherCompanyPrograms(id, createdID); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{
			"company_id":     createdID,
			"imported":       added,
			"skipped":        append(skipped, strconv.Itoa(skippedCount)+" already in company scope"),
			"invalid":        invalid,
			"errors":         errs,
			"snapshot_scope": snapshotScope,
			"policy_hash":    policyHash,
		})
		return
	case req.CompanyID != nil:
		c, err := cs.GetCompany(*req.CompanyID)
		if err != nil || c == nil {
			writeErr(w, 404, "company not found")
			return
		}
		companyID = *req.CompanyID
	default:
		writeErr(w, 400, "company_id or create_name is required")
		return
	}

	added, skippedCount, invalid, errs, err := cs.AddScopeInputsChecked(companyID, inputs, reason)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := pg.SetProgramCompany(id, &companyID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	snapshotScope, policyHash, err := s.snapshotProgramCompany(program, companyID, scopeRows)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := pg.DeleteOtherCompanyPrograms(id, companyID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"company_id":     companyID,
		"imported":       added,
		"skipped":        append(skipped, strconv.Itoa(skippedCount)+" already in company scope"),
		"invalid":        invalid,
		"errors":         errs,
		"snapshot_scope": snapshotScope,
		"policy_hash":    policyHash,
	})
}

// programScopeToCompanyInputs maps platform scope entries to company scope rules.
// Wildcards become their domain, URLs become their host, and entries the company
// scope parser cannot classify are reported instead of silently dropped.
func programScopeToCompanyInputs(rows []db.ProgramScopeRow) ([]db.ScopeInput, []string) {
	inputs := make([]db.ScopeInput, 0, len(rows))
	skipped := make([]string, 0)
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		raw := strings.TrimSpace(row.Identifier)
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		// "*." is the platform's wildcard prefix; the company model matches the
		// registrable domain and derives subdomains from assets.
		candidate := strings.TrimPrefix(strings.TrimPrefix(raw, "*."), "*")
		parsed, err := db.ParseAutoScopeLine(candidate)
		if err != nil {
			skipped = append(skipped, raw+": "+err.Error())
			continue
		}
		value := ""
		switch parsed.Kind {
		case "domain":
			value = parsed.Domain
		case "ip", "cidr":
			value = parsed.Net
		default:
			value = parsed.Value
		}
		if strings.TrimSpace(value) == "" {
			skipped = append(skipped, raw+": no usable value")
			continue
		}
		inputs = append(inputs, db.ScopeInput{Kind: parsed.Kind, Value: value})
	}
	return inputs, skipped
}

// normalizeBugcrowdCredential accepts a bare cookie value or a Cookie header
// pasted from DevTools. Control characters are refused: they cannot be part of a
// cookie header, and accepting them would let a stored value poison the header.
// A value containing "=" is ambiguous (session value or header), so it must name
// the cookie it carries; otherwise a malformed paste would be sent as a nameless
// cookie and read as an expired session.
func normalizeBugcrowdCredential(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) >= 7 && strings.EqualFold(s[:7], "Cookie:") {
		s = strings.TrimSpace(s[7:])
	}
	if strings.ContainsAny(s, "\r\n\x00") {
		return "", errors.New("the session cookie contains control characters")
	}
	if strings.Contains(s, "=") && !strings.Contains(s, "_bugcrowd_session=") {
		return "", errors.New("a value containing \"=\" must be a Cookie header carrying _bugcrowd_session=<value>")
	}
	return s, nil
}

// refreshProgram re-reads one program's scope on demand, for when a single program is what
// the operator is looking at and its stored scope is older than the platform's.
func (s *Server) refreshProgram(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	if s.programPoller == nil {
		writeErr(w, 503, "poller unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid program id")
		return
	}
	program, err := pg.GetBountyProgram(id)
	if err != nil {
		writeErr(w, 404, "program not found")
		return
	}
	if err := s.programPoller.RefreshProgram(r.Context(), program.Platform, program.Handle); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "platform": program.Platform, "handle": program.Handle})
}

// backfillProgramDates dates scope that was stored before the platform's history was read,
// using one changelog request per program. Bounded per call so an operator (or the poller)
// can walk a whole platform in slices without a long request.
func (s *Server) backfillProgramDates(w http.ResponseWriter, r *http.Request) {
	if s.programPoller == nil {
		writeErr(w, 503, "poller unavailable")
		return
	}
	platform := strings.TrimSpace(r.URL.Query().Get("platform"))
	if !isProgramPlatform(platform) {
		writeErr(w, 400, "unknown platform")
		return
	}
	limit := atoiDefault(r.URL.Query().Get("limit"), 100)
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	programsDated, rowsDated, err := s.programPoller.BackfillScopeDates(r.Context(), platform, limit, 30*24*time.Hour)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "platform": platform, "programs_dated": programsDated, "rows_dated": rowsDated,
	})
}
