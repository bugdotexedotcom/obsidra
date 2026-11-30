package server

// The program_intel host tool: a deferred, read-only gateway to the bounty
// program inventory stored in bounty_programs/program_scope. It returns the
// compact facts an agent needs to choose and understand a target - payout rows,
// hunt score, scope counts, samples and recent history - and deliberately never
// returns the stored policy text, the per-asset instructions or the raw stats
// blob. Every read goes through the db/bountyprograms.go API.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/db"
	"obsidra/programs"
)

const programIntelToolName = "program_intel"

const (
	programIntelListDefaultLimit  = 20
	programIntelListMaxLimit      = 50
	programIntelScopeDefaultLimit = 50
	programIntelScopeMaxLimit     = 200
	// programIntelSampleLimit bounds the identifiers shown per asset type in the
	// detail scope summary.
	programIntelSampleLimit = 5
	// programIntelIdentifierChars is the hard cap on any identifier the tool
	// returns, so one long URL cannot bloat the result.
	programIntelIdentifierChars = 120
	programIntelEventLimit      = 10
	programIntelFreshWindow     = 7 * 24 * time.Hour
)

// programIntelPlatforms is the schema enum and the only accepted platform set.
var programIntelPlatforms = []string{"hackerone", "bugcrowd"}

// programIntelSorts is the schema enum for the list ordering. Any other value
// (or none) falls back to the db layer's default recent_change order.
var programIntelSorts = []string{"recent_change", "name", "score", "newest", "fresh"}

// programIntelArgs is the union of every action's input; each action reads only
// the fields its schema documents.
type programIntelArgs struct {
	Action       string          `json:"action"`
	Query        string          `json:"query"`
	Platform     string          `json:"platform"`
	BountiesOnly bool            `json:"bounties_only"`
	FreshOnly    bool            `json:"fresh_only"`
	Sort         string          `json:"sort"`
	Limit        int             `json:"limit"`
	Offset       int             `json:"offset"`
	Handle       string          `json:"handle"`
	ID           json.RawMessage `json:"id"`
	AssetType    string          `json:"asset_type"`
}

// programIntelListRow is one compact program on the list.
type programIntelListRow struct {
	ID                 int64      `json:"id"`
	Platform           string     `json:"platform"`
	Handle             string     `json:"handle"`
	Name               string     `json:"name"`
	OffersBounties     bool       `json:"offers_bounties"`
	SubmissionState    string     `json:"submission_state,omitempty"`
	StartedAcceptingAt *time.Time `json:"started_accepting_at,omitempty"`
	ScopeTotal         int        `json:"scope_total"`
	ScopeFresh7d       int        `json:"scope_fresh_7d"`
	LastChangeAt       *time.Time `json:"last_change_at,omitempty"`
	HuntScore          *int       `json:"hunt_score,omitempty"`
	HasPayoutTable     bool       `json:"has_payout_table"`
}

type programIntelListOut struct {
	Programs []programIntelListRow `json:"programs"`
	Count    int                   `json:"count"`
}

// programIntelStats is the parsed public stats summary. Fields the platform did
// not report stay omitted; the raw JSON blob is never echoed.
type programIntelStats struct {
	ReportsReceived90d    int        `json:"reports_received_90d,omitempty"`
	ResolvedReports       int        `json:"resolved_reports,omitempty"`
	AverageBountyLower    float64    `json:"average_bounty_lower,omitempty"`
	AverageBountyUpper    float64    `json:"average_bounty_upper,omitempty"`
	FirstResponseDays     float64    `json:"first_response_days,omitempty"`
	BountyTimeDays        float64    `json:"bounty_time_days,omitempty"`
	ResponseEfficiencyPct int        `json:"response_efficiency_pct,omitempty"`
	Competitiveness       string     `json:"competitiveness,omitempty"`
	LastReportResolvedAt  *time.Time `json:"last_report_resolved_at,omitempty"`
}

// programIntelScopeGroup is one asset type's slice of the detail scope summary.
type programIntelScopeGroup struct {
	Count          int      `json:"count"`
	BountyEligible int      `json:"bounty_eligible"`
	Samples        []string `json:"samples"`
}

type programIntelEvent struct {
	Kind      string    `json:"kind"`
	Summary   string    `json:"summary"`
	CreatedAt time.Time `json:"created_at"`
}

type programIntelDetailOut struct {
	ID                 int64                             `json:"id"`
	Platform           string                            `json:"platform"`
	Handle             string                            `json:"handle"`
	ExternalID         string                            `json:"external_id,omitempty"`
	Name               string                            `json:"name"`
	State              string                            `json:"state,omitempty"`
	SubmissionState    string                            `json:"submission_state,omitempty"`
	OffersBounties     bool                              `json:"offers_bounties"`
	OpenScope          bool                              `json:"open_scope"`
	Private            bool                              `json:"private"`
	Invited            bool                              `json:"invited"`
	CompanyID          *int64                            `json:"company_id,omitempty"`
	StartedAcceptingAt *time.Time                        `json:"started_accepting_at,omitempty"`
	PayoutTable        []programs.BountyRow              `json:"payout_table"`
	BountyCurrency     string                            `json:"bounty_currency,omitempty"`
	Stats              *programIntelStats                `json:"stats,omitempty"`
	HuntScore          *int                              `json:"hunt_score,omitempty"`
	HuntScoreFactors   []programs.ScoreFactor            `json:"hunt_score_factors,omitempty"`
	ScopeSummary       map[string]programIntelScopeGroup `json:"scope_summary"`
	RecentEvents       []programIntelEvent               `json:"recent_events"`
	ScopesSyncedAt     *time.Time                        `json:"scopes_synced_at,omitempty"`
	LastChangeAt       *time.Time                        `json:"last_change_at,omitempty"`
	Notes              []string                          `json:"notes,omitempty"`
}

// programIntelScopeRow is one in-scope asset. The identifier is clipped to
// programIntelIdentifierChars; the instruction field is never returned.
type programIntelScopeRow struct {
	AssetType             string     `json:"asset_type"`
	Identifier            string     `json:"identifier"`
	EligibleForBounty     bool       `json:"eligible_for_bounty"`
	EligibleForSubmission bool       `json:"eligible_for_submission"`
	MaxSeverity           string     `json:"max_severity,omitempty"`
	AddedAt               *time.Time `json:"added_at,omitempty"`
}

type programIntelScopeOut struct {
	ProgramID int64                  `json:"program_id"`
	Handle    string                 `json:"handle"`
	Scope     []programIntelScopeRow `json:"scope"`
	Count     int                    `json:"count"`
}

// programIntelTools builds the program intel host tool.
func (s *Server) programIntelTools() []actool.CoreTool {
	return []actool.CoreTool{s.toolProgramIntel()}
}

func (s *Server) toolProgramIntel() actool.CoreTool {
	return roTool(programIntelToolName,
		"Read the bounty program inventory (HackerOne, Bugcrowd): list programs with their scope counts, read one program's payout table, hunt score, scope summary and recent history, or list its in-scope assets. Read-only. Policy text, per-asset instructions and the raw stats blob are never returned; long identifiers are clipped.",
		objSchema(map[string]any{
			"action":        map[string]any{"type": "string", "enum": []string{"list", "detail", "scope"}, "description": "list = programs matching the filters; detail = one program (by id, or platform+handle); scope = one program's in-scope assets"},
			"query":         strParam("list: case-insensitive substring of the program name or handle"),
			"platform":      map[string]any{"type": "string", "enum": programIntelPlatforms, "description": "hackerone or bugcrowd; filters list results, and is required together with handle"},
			"bounties_only": map[string]any{"type": "boolean", "description": "list: only programs that offer bounties"},
			"fresh_only":    map[string]any{"type": "boolean", "description": "list: only programs with at least one scope asset really added in the last 7 days"},
			"sort":          map[string]any{"type": "string", "enum": programIntelSorts, "description": "list: recent_change (default), name, score, newest or fresh; an unknown value falls back to the default order"},
			"limit":         map[string]any{"type": "integer", "minimum": 1, "maximum": programIntelScopeMaxLimit, "description": "list: 1-50, default 20; scope: 1-200, default 50"},
			"offset":        map[string]any{"type": "integer", "minimum": 0, "description": "list: number of programs to skip"},
			"handle":        strParam("detail/scope: platform program handle; pass this or id, not both"),
			"id":            map[string]any{"type": "integer", "minimum": 1, "description": "detail/scope: numeric program id; pass this or handle, not both"},
			"asset_type":    strParam("scope: case-insensitive substring of the asset type, e.g. URL, SMART, APPLE, api"),
		}, "action"),
		func(_ context.Context, input json.RawMessage) (actool.Result, error) {
			if s == nil || s.m == nil || s.m.PG() == nil {
				return actool.Errorf("program_intel: the bounty program database is not available"), nil
			}
			var args programIntelArgs
			if err := json.Unmarshal(input, &args); err != nil {
				return actool.Errorf("program_intel: invalid input: " + err.Error()), nil
			}
			switch strings.ToLower(strings.TrimSpace(args.Action)) {
			case "list":
				return s.programIntelList(args)
			case "detail":
				return s.programIntelDetail(args)
			case "scope":
				return s.programIntelScope(args)
			}
			return actool.Errorf(fmt.Sprintf("program_intel: unknown action %q (want list, detail or scope)", strings.TrimSpace(args.Action))), nil
		})
}

// programIntelList answers action=list.
func (s *Server) programIntelList(args programIntelArgs) (actool.Result, error) {
	platform, ok := programIntelPlatform(args.Platform)
	if !ok {
		return actool.Errorf("program_intel: platform must be hackerone or bugcrowd"), nil
	}
	limit := args.Limit
	if limit <= 0 {
		limit = programIntelListDefaultLimit
	}
	if limit > programIntelListMaxLimit {
		limit = programIntelListMaxLimit
	}
	offset := args.Offset
	if offset < 0 {
		offset = 0
	}
	list, err := s.m.PG().ListBountyPrograms(db.ProgramFilter{
		Platform:     platform,
		Query:        strings.TrimSpace(args.Query),
		BountiesOnly: args.BountiesOnly,
		FreshOnly:    args.FreshOnly,
		Sort:         programIntelSort(args.Sort),
		Limit:        limit,
		Offset:       offset,
	})
	if err != nil {
		return actool.Errorf("program_intel: " + err.Error()), nil
	}
	ids := make([]int64, 0, len(list))
	for _, program := range list {
		ids = append(ids, program.ID)
	}
	aggregates, err := s.m.PG().ProgramScopeAggregates(ids, time.Now().Add(-programIntelFreshWindow))
	if err != nil {
		return actool.Errorf("program_intel: " + err.Error()), nil
	}
	out := programIntelListOut{Programs: make([]programIntelListRow, 0, len(list))}
	for _, program := range list {
		aggregate := aggregates[program.ID]
		out.Programs = append(out.Programs, programIntelListRow{
			ID:                 program.ID,
			Platform:           program.Platform,
			Handle:             program.Handle,
			Name:               program.Name,
			OffersBounties:     program.OffersBounties,
			SubmissionState:    program.SubmissionState,
			StartedAcceptingAt: program.StartedAcceptingAt,
			ScopeTotal:         aggregate.Total,
			ScopeFresh7d:       aggregate.Fresh,
			LastChangeAt:       program.LastChangeAt,
			HuntScore:          program.HuntScore,
			HasPayoutTable:     programIntelHasPayoutTable(program.BountyTable),
		})
	}
	out.Count = len(out.Programs)
	return jsonResult(out)
}

// programIntelDetail answers action=detail.
func (s *Server) programIntelDetail(args programIntelArgs) (actool.Result, error) {
	program, failure, ok := s.programIntelProgram(args)
	if !ok {
		return failure, nil
	}
	notes := make([]string, 0, 2)
	table := programIntelPayoutTable(program.BountyTable, &notes)
	stats := programIntelParseStats(program.Stats)
	scope, err := s.m.PG().ListProgramScope(program.ID, false)
	if err != nil {
		return actool.Errorf("program_intel: " + err.Error()), nil
	}
	events, err := s.m.PG().ListProgramEvents(program.ID, programIntelEventLimit, 0, "")
	if err != nil {
		return actool.Errorf("program_intel: " + err.Error()), nil
	}
	out := programIntelDetailOut{
		ID:                 program.ID,
		Platform:           program.Platform,
		Handle:             program.Handle,
		ExternalID:         program.ExternalID,
		Name:               program.Name,
		State:              program.State,
		SubmissionState:    program.SubmissionState,
		OffersBounties:     program.OffersBounties,
		OpenScope:          program.OpenScope,
		Private:            program.Private,
		Invited:            program.Invited,
		CompanyID:          program.CompanyID,
		StartedAcceptingAt: program.StartedAcceptingAt,
		PayoutTable:        table.Rows,
		BountyCurrency:     strings.TrimSpace(table.Currency),
		Stats:              stats,
		ScopeSummary:       programIntelSummarizeScope(scope),
		RecentEvents:       make([]programIntelEvent, 0, len(events)),
		ScopesSyncedAt:     program.ScopesSyncedAt,
		LastChangeAt:       program.LastChangeAt,
		Notes:              notes,
	}
	if score := storedScore(*program); score != nil {
		value := score.Value
		out.HuntScore = &value
		out.HuntScoreFactors = score.Factors
	}
	for _, event := range events {
		out.RecentEvents = append(out.RecentEvents, programIntelEvent{
			Kind: event.Kind, Summary: event.Summary, CreatedAt: event.OccurredAt,
		})
	}
	return jsonResult(out)
}

// programIntelScope answers action=scope.
func (s *Server) programIntelScope(args programIntelArgs) (actool.Result, error) {
	program, failure, ok := s.programIntelProgram(args)
	if !ok {
		return failure, nil
	}
	limit := args.Limit
	if limit <= 0 {
		limit = programIntelScopeDefaultLimit
	}
	if limit > programIntelScopeMaxLimit {
		limit = programIntelScopeMaxLimit
	}
	filter := strings.ToLower(strings.TrimSpace(args.AssetType))
	list, err := s.m.PG().ListProgramScope(program.ID, false)
	if err != nil {
		return actool.Errorf("program_intel: " + err.Error()), nil
	}
	out := programIntelScopeOut{
		ProgramID: program.ID,
		Handle:    program.Handle,
		Scope:     make([]programIntelScopeRow, 0, len(list)),
	}
	for _, row := range list {
		if len(out.Scope) >= limit {
			break
		}
		if filter != "" && !strings.Contains(strings.ToLower(row.AssetType), filter) {
			continue
		}
		out.Scope = append(out.Scope, programIntelScopeRow{
			AssetType:             row.AssetType,
			Identifier:            programIntelClip(row.Identifier, programIntelIdentifierChars),
			EligibleForBounty:     row.EligibleForBounty,
			EligibleForSubmission: row.EligibleForSubmission,
			MaxSeverity:           row.MaxSeverity,
			AddedAt:               row.AddedAt,
		})
	}
	out.Count = len(out.Scope)
	return jsonResult(out)
}

// programIntelProgram resolves the detail/scope target from id or platform+handle.
func (s *Server) programIntelProgram(args programIntelArgs) (*db.BountyProgram, actool.Result, bool) {
	id := int64(0)
	if raw := strings.TrimSpace(string(args.ID)); raw != "" && raw != "null" {
		id = parseProfileID(args.ID)
		if id <= 0 {
			return nil, actool.Errorf("program_intel: invalid id"), false
		}
	}
	handle := strings.TrimSpace(args.Handle)
	if id > 0 && handle != "" {
		return nil, actool.Errorf("program_intel: give either handle or id, not both"), false
	}
	if id <= 0 && handle == "" {
		return nil, actool.Errorf("program_intel: handle or id is required"), false
	}
	platform, ok := programIntelPlatform(args.Platform)
	if !ok {
		return nil, actool.Errorf("program_intel: platform must be hackerone or bugcrowd"), false
	}
	var (
		program *db.BountyProgram
		err     error
	)
	if id > 0 {
		program, err = s.m.PG().GetBountyProgram(id)
	} else {
		if platform == "" {
			return nil, actool.Errorf("program_intel: platform is required with handle"), false
		}
		program, err = s.m.PG().GetBountyProgramByHandle(platform, handle)
	}
	if errors.Is(err, db.ErrBountyProgramNotFound) {
		return nil, actool.Errorf("program_intel: program not found"), false
	}
	if err != nil {
		return nil, actool.Errorf("program_intel: " + err.Error()), false
	}
	return program, actool.Result{}, true
}

// programIntelPlatform normalizes and validates the platform filter. Empty means
// "every platform" and is valid; anything outside the enum is not.
func programIntelPlatform(platform string) (string, bool) {
	normalized := strings.ToLower(strings.TrimSpace(platform))
	if normalized == "" {
		return "", true
	}
	for _, allowed := range programIntelPlatforms {
		if normalized == allowed {
			return normalized, true
		}
	}
	return "", false
}

// programIntelSort maps the list sort enum onto the db layer's names. An unknown
// value falls back to the default (recent_change) instead of failing the call.
func programIntelSort(sort string) string {
	switch strings.ToLower(strings.TrimSpace(sort)) {
	case "name":
		return "name"
	case "score":
		return "score"
	case "newest":
		return "newest"
	case "fresh":
		return "fresh"
	}
	return ""
}

// programIntelPayoutTable decodes the stored bounty table and records a note when
// it is absent or unreadable. Rows is never nil so the JSON carries [].
func programIntelPayoutTable(raw json.RawMessage, notes *[]string) programs.BountyTable {
	table := programs.BountyTable{Rows: make([]programs.BountyRow, 0)}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &table); err != nil {
			table.Rows = make([]programs.BountyRow, 0)
			*notes = append(*notes, "payout table could not be parsed")
		}
	}
	if table.Rows == nil {
		table.Rows = make([]programs.BountyRow, 0)
	}
	if len(table.Rows) == 0 && len(*notes) == 0 {
		*notes = append(*notes, "no payout table")
	}
	return table
}

// programIntelHasPayoutTable reports whether a stored bounty table has any row.
func programIntelHasPayoutTable(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var table programs.BountyTable
	if err := json.Unmarshal(raw, &table); err != nil {
		return false
	}
	return len(table.Rows) > 0
}

// programIntelParseStats decodes the stored public stats into the compact
// summary. The raw blob (and every unknown field) is dropped.
func programIntelParseStats(raw json.RawMessage) *programIntelStats {
	if len(raw) == 0 {
		return nil
	}
	var stats programs.ProgramStats
	if err := json.Unmarshal(raw, &stats); err != nil {
		return nil
	}
	return &programIntelStats{
		ReportsReceived90d:    stats.ReportsReceived90d,
		ResolvedReports:       stats.ResolvedReportCount,
		AverageBountyLower:    stats.AverageBountyLower,
		AverageBountyUpper:    stats.AverageBountyUpper,
		FirstResponseDays:     stats.FirstResponseDays,
		BountyTimeDays:        stats.BountyTimeDays,
		ResponseEfficiencyPct: stats.ResponseEfficiencyPct,
		Competitiveness:       strings.TrimSpace(stats.Competitiveness),
		LastReportResolvedAt:  stats.LastReportResolvedAt,
	}
}

// programIntelSummarizeScope groups active scope rows by asset type, carrying the
// count, the bounty-eligible count and up to programIntelSampleLimit clipped
// identifiers per type.
func programIntelSummarizeScope(rows []db.ProgramScopeRow) map[string]programIntelScopeGroup {
	summary := make(map[string]programIntelScopeGroup, len(rows))
	for _, row := range rows {
		assetType := strings.TrimSpace(row.AssetType)
		if assetType == "" {
			assetType = "unknown"
		}
		group, ok := summary[assetType]
		if !ok {
			group = programIntelScopeGroup{Samples: make([]string, 0, programIntelSampleLimit)}
		}
		group.Count++
		if row.EligibleForBounty {
			group.BountyEligible++
		}
		if len(group.Samples) < programIntelSampleLimit {
			group.Samples = append(group.Samples, programIntelClip(row.Identifier, programIntelIdentifierChars))
		}
		summary[assetType] = group
	}
	return summary
}

// programIntelClip cuts text to max runes so a multibyte identifier never splits
// mid-character.
func programIntelClip(text string, max int) string {
	runes := []rune(strings.TrimSpace(text))
	if len(runes) <= max {
		return string(runes)
	}
	return string(runes[:max])
}
