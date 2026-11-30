package programs

import (
	"encoding/json"
	"fmt"
	"time"
)

// Insight is the cached LLM verdict for one program and window, in the wire shape the
// hunt board returns. Everything in it must be grounded in the facts the model was
// given; the validator in this package rejects output that is not.
type Insight struct {
	ProgramID   int64          `json:"program_id"`
	WindowDays  int            `json:"window_days"`
	Priority    int            `json:"priority"`
	Verdict     string         `json:"verdict"`
	Summary     string         `json:"summary"`
	Reasons     []string       `json:"reasons"`
	Angles      []string       `json:"angles"`
	Risks       []string       `json:"risks"`
	Assets      []InsightAsset `json:"assets"`
	Model       string         `json:"model"`
	GeneratedAt time.Time      `json:"generated_at"`
	Stale       bool           `json:"stale"`
}

// InsightAsset is the model's note on one new asset.
type InsightAsset struct {
	Identifier string `json:"identifier"`
	Interest   string `json:"interest"`
	Note       string `json:"note"`
}

// Insight verdicts, best first.
const (
	VerdictHuntNow    = "hunt_now"
	VerdictWorthALook = "worth_a_look"
	VerdictLow        = "low"
	VerdictSkip       = "skip"
)

// How attractive the model found one asset.
const (
	InterestHigh   = "high"
	InterestMedium = "medium"
	InterestLow    = "low"
)

// Lowest priority of each verdict band. A verdict always agrees with the band its
// priority falls in, so the two can never rank a program differently.
const (
	PriorityHuntNowMin    = 80
	PriorityWorthALookMin = 50
	PriorityLowMin        = 20
	PriorityMax           = 100
)

// VerdictForPriority returns the verdict of the band a priority falls in. Values
// outside 0..100 are clamped by the comparisons.
func VerdictForPriority(priority int) string {
	switch {
	case priority >= PriorityHuntNowMin:
		return VerdictHuntNow
	case priority >= PriorityWorthALookMin:
		return VerdictWorthALook
	case priority >= PriorityLowMin:
		return VerdictLow
	default:
		return VerdictSkip
	}
}

// IsVerdict reports whether v is one of the four verdicts.
func IsVerdict(v string) bool {
	switch v {
	case VerdictHuntNow, VerdictWorthALook, VerdictLow, VerdictSkip:
		return true
	}
	return false
}

// IsInterest reports whether v is one of the three interest levels.
func IsInterest(v string) bool {
	switch v {
	case InterestHigh, InterestMedium, InterestLow:
		return true
	}
	return false
}

// InsightPayload is the part of an Insight that program_insights.payload stores. The
// priority and verdict live in their own columns so the board can order by them.
type InsightPayload struct {
	Summary string         `json:"summary"`
	Reasons []string       `json:"reasons"`
	Angles  []string       `json:"angles"`
	Risks   []string       `json:"risks"`
	Assets  []InsightAsset `json:"assets"`
}

// StoredPayload renders the payload column value of an insight.
func (i Insight) StoredPayload() ([]byte, error) {
	return json.Marshal(InsightPayload{
		Summary: i.Summary,
		Reasons: nonNilStrings(i.Reasons),
		Angles:  nonNilStrings(i.Angles),
		Risks:   nonNilStrings(i.Risks),
		Assets:  nonNilAssets(i.Assets),
	})
}

// InsightFromStored rebuilds the wire insight from a stored row. Lists are never nil,
// so the wire shape always carries arrays.
func InsightFromStored(programID int64, windowDays, priority int, verdict, model string, generatedAt time.Time, payload []byte) (Insight, error) {
	var p InsightPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return Insight{}, fmt.Errorf("decoding stored insight payload: %w", err)
	}
	return Insight{
		ProgramID:   programID,
		WindowDays:  windowDays,
		Priority:    priority,
		Verdict:     verdict,
		Summary:     p.Summary,
		Reasons:     nonNilStrings(p.Reasons),
		Angles:      nonNilStrings(p.Angles),
		Risks:       nonNilStrings(p.Risks),
		Assets:      nonNilAssets(p.Assets),
		Model:       model,
		GeneratedAt: generatedAt,
	}, nil
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func nonNilAssets(in []InsightAsset) []InsightAsset {
	if in == nil {
		return []InsightAsset{}
	}
	return in
}
