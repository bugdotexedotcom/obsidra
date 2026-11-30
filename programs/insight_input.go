package programs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Limits on what one program may contribute to a prompt. They keep the request small
// and make the input hash depend only on facts the model can actually see.
const (
	InsightMaxFreshAssets = 25
	InsightMaxHistory     = 5
	InsightPolicyChars    = 2000
	insightMaxHistoryText = 300
)

// InsightInput is everything the model is told about ONE program, and the exact
// structure the cache hash is computed over. It carries no clock reading and no
// per-read timestamp (a stats capture time changes on every poll), so the same
// program state always hashes the same.
type InsightInput struct {
	// ProgramID routes the verdict back to its row; the model never sees it.
	ProgramID int64 `json:"-"`

	Platform        string `json:"platform"`
	Name            string `json:"name"`
	Handle          string `json:"handle"`
	SubmissionState string `json:"submission_state"`
	OffersBounties  bool   `json:"offers_bounties"`
	OpenScope       bool   `json:"open_scope"`
	// Launched is the program's launch date (YYYY-MM-DD), empty when unknown.
	Launched   string       `json:"launched,omitempty"`
	WindowDays int          `json:"window_days"`
	HuntScore  InsightScore `json:"hunt_score"`

	BountyCurrency string             `json:"bounty_currency,omitempty"`
	BountyTable    []InsightBountyRow `json:"bounty_table"`
	// PublicStats is omitted when the platform has published none.
	PublicStats *InsightStats `json:"public_stats,omitempty"`

	TotalScope       int                 `json:"total_scope"`
	FreshScope       int                 `json:"fresh_scope"`
	FreshBountyScope int                 `json:"fresh_bounty_scope"`
	FreshAssets      []InsightFreshAsset `json:"fresh_assets"`
	RecentHistory    []InsightHistory    `json:"recent_history"`

	PolicyExcerpt   string `json:"policy_excerpt"`
	PolicyTruncated bool   `json:"policy_truncated,omitempty"`
}

// InsightScore is the deterministic HuntScore with the reason behind each factor, so
// the model can cite why the number is what it is.
type InsightScore struct {
	Value   int                  `json:"value"`
	Band    string               `json:"band"`
	Factors []InsightScoreFactor `json:"factors"`
}

// InsightScoreFactor is one HuntScore factor.
type InsightScoreFactor struct {
	Name      string  `json:"name"`
	Points    float64 `json:"points"`
	MaxPoints float64 `json:"max_points"`
	Reason    string  `json:"reason"`
}

// InsightBountyRow is one severity row of the bounty table.
type InsightBountyRow struct {
	Severity string  `json:"severity"`
	Min      float64 `json:"min,omitempty"`
	Max      float64 `json:"max,omitempty"`
	Amount   float64 `json:"amount,omitempty"`
	Label    string  `json:"label,omitempty"`
}

// InsightStats is the public program metrics the platform exposes. Zero floats mean
// the platform did not report the figure.
type InsightStats struct {
	AverageBountyLower    float64 `json:"average_bounty_lower,omitempty"`
	AverageBountyUpper    float64 `json:"average_bounty_upper,omitempty"`
	FirstResponseDays     float64 `json:"first_response_days,omitempty"`
	BountyTimeDays        float64 `json:"bounty_time_days,omitempty"`
	ReportsReceived90d    int     `json:"reports_received_90d"`
	ResolvedReports       int     `json:"resolved_reports"`
	ResponseEfficiencyPct int     `json:"response_efficiency_pct,omitempty"`
	Competitiveness       string  `json:"competitiveness,omitempty"`
}

// InsightFreshAsset is one really-added asset inside the window.
type InsightFreshAsset struct {
	Type        string `json:"type"`
	Identifier  string `json:"identifier"`
	MaxSeverity string `json:"max_severity,omitempty"`
	Bounty      bool   `json:"bounty"`
	AddedAt     string `json:"added_at"`
	AddedSource string `json:"added_source"`
}

// InsightHistory is one recent non-baseline history entry.
type InsightHistory struct {
	Kind    string `json:"kind"`
	Summary string `json:"summary"`
	At      string `json:"at"`
}

// InsightSource is the raw material for one program, copied by the caller out of its
// own storage types. BuildInsightInput turns it into the capped, ordered input.
type InsightSource struct {
	ProgramID          int64
	Platform           string
	Name               string
	Handle             string
	SubmissionState    string
	OffersBounties     bool
	OpenScope          bool
	StartedAcceptingAt *time.Time
	WindowDays         int
	Score              HuntScore
	BountyTable        BountyTable
	Stats              *ProgramStats
	TotalScope         int
	FreshScope         int
	FreshBountyScope   int
	FreshAssets        []InsightAssetSource
	History            []InsightHistorySource
	// HistorySince is the start of the window; older history entries are left out.
	// A caller-supplied cutoff keeps the builder free of clock reads.
	HistorySince time.Time
	Policy       string
}

// InsightAssetSource is one fresh asset before formatting.
type InsightAssetSource struct {
	Type        string
	Identifier  string
	MaxSeverity string
	Bounty      bool
	AddedAt     time.Time
	AddedSource string
}

// InsightHistorySource is one history row before filtering.
type InsightHistorySource struct {
	Kind       string
	Summary    string
	OccurredAt time.Time
	// Baseline entries anchor the timeline but are not news, so they never reach the model.
	Baseline bool
}

// BuildInsightInput assembles the model input: assets and history newest first and
// capped, the policy flattened to one line and cut, every list non-nil. The ordering
// is fully determined by the data, never by the order the caller listed it in.
func BuildInsightInput(src InsightSource) InsightInput {
	in := InsightInput{
		ProgramID:        src.ProgramID,
		Platform:         strings.TrimSpace(src.Platform),
		Name:             strings.TrimSpace(src.Name),
		Handle:           strings.TrimSpace(src.Handle),
		SubmissionState:  strings.ToLower(strings.TrimSpace(src.SubmissionState)),
		OffersBounties:   src.OffersBounties,
		OpenScope:        src.OpenScope,
		WindowDays:       src.WindowDays,
		HuntScore:        scoreForInsight(src.Score),
		BountyCurrency:   strings.TrimSpace(src.BountyTable.Currency),
		BountyTable:      bountyRowsForInsight(src.BountyTable),
		TotalScope:       src.TotalScope,
		FreshScope:       src.FreshScope,
		FreshBountyScope: src.FreshBountyScope,
		FreshAssets:      freshAssetsForInsight(src.FreshAssets),
		RecentHistory:    historyForInsight(src.History, src.HistorySince),
	}
	if src.StartedAcceptingAt != nil && !src.StartedAcceptingAt.IsZero() {
		in.Launched = src.StartedAcceptingAt.UTC().Format("2006-01-02")
	}
	if src.Stats != nil {
		in.PublicStats = &InsightStats{
			AverageBountyLower:    roundTenth(src.Stats.AverageBountyLower),
			AverageBountyUpper:    roundTenth(src.Stats.AverageBountyUpper),
			FirstResponseDays:     roundTenth(src.Stats.FirstResponseDays),
			BountyTimeDays:        roundTenth(src.Stats.BountyTimeDays),
			ReportsReceived90d:    src.Stats.ReportsReceived90d,
			ResolvedReports:       src.Stats.ResolvedReportCount,
			ResponseEfficiencyPct: src.Stats.ResponseEfficiencyPct,
			Competitiveness:       strings.TrimSpace(src.Stats.Competitiveness),
		}
	}
	in.PolicyExcerpt, in.PolicyTruncated = policyExcerpt(src.Policy)
	return in
}

// InputHash is the cache key of an input: the SHA-256 of its canonical JSON.
func InputHash(in InsightInput) string {
	sum := sha256.Sum256(canonicalInputJSON(in))
	return hex.EncodeToString(sum[:])
}

// canonicalInputJSON renders the input with struct field order and no HTML escaping,
// after turning nil lists into empty ones so a missing list and an empty one agree.
func canonicalInputJSON(in InsightInput) []byte {
	in = in.withNonNilLists()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	// Every field is a plain string, number, bool or slice of those: encoding cannot fail.
	_ = enc.Encode(in)
	return bytes.TrimRight(buf.Bytes(), "\n")
}

func (in InsightInput) withNonNilLists() InsightInput {
	if in.HuntScore.Factors == nil {
		in.HuntScore.Factors = []InsightScoreFactor{}
	}
	if in.BountyTable == nil {
		in.BountyTable = []InsightBountyRow{}
	}
	if in.FreshAssets == nil {
		in.FreshAssets = []InsightFreshAsset{}
	}
	if in.RecentHistory == nil {
		in.RecentHistory = []InsightHistory{}
	}
	return in
}

func scoreForInsight(score HuntScore) InsightScore {
	out := InsightScore{Value: score.Value, Band: score.Band, Factors: make([]InsightScoreFactor, 0, len(score.Factors))}
	for _, f := range score.Factors {
		out.Factors = append(out.Factors, InsightScoreFactor{
			Name:      f.Name,
			Points:    roundTenth(f.Points),
			MaxPoints: roundTenth(f.MaxPoints),
			Reason:    strings.TrimSpace(f.Reason),
		})
	}
	return out
}

func bountyRowsForInsight(table BountyTable) []InsightBountyRow {
	rows := make([]InsightBountyRow, 0, len(table.Rows))
	for _, r := range table.Rows {
		severity := strings.ToLower(strings.TrimSpace(r.Severity))
		if severity == "" {
			continue
		}
		row := InsightBountyRow{Severity: severity, Label: strings.TrimSpace(r.Label)}
		if r.Range {
			row.Min, row.Max = r.Min, r.Max
		} else {
			row.Amount = r.Amount
		}
		rows = append(rows, row)
	}
	return rows
}

func freshAssetsForInsight(src []InsightAssetSource) []InsightFreshAsset {
	type key struct{ kind, identifier string }
	seen := make(map[key]bool, len(src))
	items := make([]InsightAssetSource, 0, len(src))
	for _, a := range src {
		a.Identifier = strings.TrimSpace(a.Identifier)
		a.Type = strings.TrimSpace(a.Type)
		k := key{strings.ToLower(a.Type), a.Identifier}
		if a.Identifier == "" || seen[k] {
			continue
		}
		seen[k] = true
		items = append(items, a)
	}
	sort.SliceStable(items, func(i, j int) bool {
		if !items[i].AddedAt.Equal(items[j].AddedAt) {
			return items[i].AddedAt.After(items[j].AddedAt)
		}
		if items[i].Type != items[j].Type {
			return items[i].Type < items[j].Type
		}
		return items[i].Identifier < items[j].Identifier
	})
	if len(items) > InsightMaxFreshAssets {
		items = items[:InsightMaxFreshAssets]
	}
	out := make([]InsightFreshAsset, 0, len(items))
	for _, a := range items {
		out = append(out, InsightFreshAsset{
			Type:        a.Type,
			Identifier:  a.Identifier,
			MaxSeverity: strings.ToLower(strings.TrimSpace(a.MaxSeverity)),
			Bounty:      a.Bounty,
			AddedAt:     a.AddedAt.UTC().Format(time.RFC3339),
			AddedSource: strings.TrimSpace(a.AddedSource),
		})
	}
	return out
}

func historyForInsight(src []InsightHistorySource, since time.Time) []InsightHistory {
	items := make([]InsightHistorySource, 0, len(src))
	for _, h := range src {
		if h.Baseline || strings.TrimSpace(h.Summary) == "" {
			continue
		}
		if !since.IsZero() && h.OccurredAt.Before(since) {
			continue
		}
		items = append(items, h)
	}
	sort.SliceStable(items, func(i, j int) bool {
		if !items[i].OccurredAt.Equal(items[j].OccurredAt) {
			return items[i].OccurredAt.After(items[j].OccurredAt)
		}
		if items[i].Kind != items[j].Kind {
			return items[i].Kind < items[j].Kind
		}
		return items[i].Summary < items[j].Summary
	})
	if len(items) > InsightMaxHistory {
		items = items[:InsightMaxHistory]
	}
	out := make([]InsightHistory, 0, len(items))
	for _, h := range items {
		summary, _ := cutRunes(collapseSpaces(h.Summary), insightMaxHistoryText)
		out = append(out, InsightHistory{
			Kind:    strings.TrimSpace(h.Kind),
			Summary: summary,
			At:      h.OccurredAt.UTC().Format(time.RFC3339),
		})
	}
	return out
}

// policyExcerpt flattens the policy to single spaces and keeps its first
// InsightPolicyChars characters. The flag tells the model the text was cut.
func policyExcerpt(policy string) (string, bool) {
	return cutRunes(collapseSpaces(policy), InsightPolicyChars)
}

// collapseSpaces turns every run of whitespace into one space and trims the ends.
func collapseSpaces(s string) string {
	return strings.Join(strings.FieldsFunc(s, unicode.IsSpace), " ")
}

// cutRunes keeps at most max characters (not bytes) and reports whether it cut.
func cutRunes(s string, max int) (string, bool) {
	if max <= 0 {
		return "", s != ""
	}
	if len(s) <= max {
		return s, false
	}
	count := 0
	for i := range s {
		if count == max {
			return s[:i], true
		}
		count++
	}
	return s, false
}

func roundTenth(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*10) / 10
}
