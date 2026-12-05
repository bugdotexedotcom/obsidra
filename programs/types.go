// Package programs tracks bug bounty programs from researcher platforms: their
// scope, policy, bounty table and public stats, plus the history of what changed
// between polls.
//
// The package is deliberately pure: platform clients produce Snapshot values,
// the diff and score functions compare them, and the server/db layers persist the
// result. Nothing here talks to a database or an HTTP server, so the change
// detection and the HuntScore can be tested without network access.
package programs

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Platform identifiers. The string is stored in Postgres, so it must stay stable.
const (
	PlatformHackerOne   = "hackerone"
	PlatformHackenProof = "hackenproof"
	PlatformBugcrowd    = "bugcrowd"
)

// ErrScopeListingTruncated reports that the platform stopped a scope listing at
// its own record limit. The poller may store the partial page set, but it must
// not treat the result as a complete listing and remove the rest.
var ErrScopeListingTruncated = errors.New("scope listing truncated by the platform")

// ScopeItem is one in-scope asset exactly as the platform lists it.
type ScopeItem struct {
	ExternalID            string    `json:"external_id,omitempty"`
	AssetType             string    `json:"asset_type"`
	Identifier            string    `json:"identifier"`
	EligibleForBounty     bool      `json:"eligible_for_bounty"`
	EligibleForSubmission bool      `json:"eligible_for_submission"`
	MaxSeverity           string    `json:"max_severity,omitempty"`
	Instruction           string    `json:"instruction,omitempty"`
	CreatedAt             time.Time `json:"created_at,omitempty"`
	UpdatedAt             time.Time `json:"updated_at,omitempty"`
	// DateFromHistory marks CreatedAt as derived from the platform's own version history
	// rather than reported per asset (Bugcrowd publishes no per-asset date).
	DateFromHistory bool `json:"-"`
	// DateBound marks CreatedAt as an upper bound: the asset was already present in the
	// newest version we read, so it was added no later than that version's date.
	DateBound bool `json:"-"`
}

// scopeKeySeparator joins the asset type and identifier inside Key. The ASCII unit
// separator cannot occur in a real asset identifier. It must not be NUL: the key is
// serialized into history payloads, JSON writes NUL as \u0000, and PostgreSQL's jsonb
// rejects that escape, which used to drop whole history events.
const scopeKeySeparator = "\x1f"

// Key identifies a scope entry across polls. The platform id is not part of it:
// a re-added asset keeps its identity even when the platform assigns a new id.
func (s ScopeItem) Key() string {
	return strings.ToLower(strings.TrimSpace(s.AssetType)) + scopeKeySeparator + strings.TrimSpace(s.Identifier)
}

// DiffOp is the kind of one segment in a word-level diff.
type DiffOp string

const (
	DiffEqual  DiffOp = "equal"
	DiffInsert DiffOp = "insert"
	DiffDelete DiffOp = "delete"
)

// DiffSegment is one run of words with the same op.
type DiffSegment struct {
	Op   DiffOp `json:"op"`
	Text string `json:"text"`
}

// TextDiff is a word-level diff of two texts.
type TextDiff struct {
	Segments []DiffSegment `json:"segments"`
	Added    int           `json:"added"`   // words inserted
	Removed  int           `json:"removed"` // words deleted
	Changed  bool          `json:"changed"`
}

// Summary renders a short human line such as "+12 -4 words".
func (d TextDiff) Summary() string {
	if !d.Changed {
		return "no change"
	}
	return fmt.Sprintf("+%d -%d words", d.Added, d.Removed)
}

// ScopeChangeKind classifies one scope change between two polls.
type ScopeChangeKind string

const (
	ScopeAdded   ScopeChangeKind = "scope_added"
	ScopeRemoved ScopeChangeKind = "scope_removed"
	ScopeEdited  ScopeChangeKind = "scope_edited"
	// ScopeReadded is an asset that left the listing and came back. It is reported
	// apart from a brand new asset because it is usually a flip of the platform's
	// own scope toggle, not new attack surface.
	ScopeReadded ScopeChangeKind = "scope_readded"
)

// ScopeFieldChange is one edited attribute of a scope entry.
type ScopeFieldChange struct {
	Field string `json:"field"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
}

// ScopeChange is one added, removed or edited scope entry.
type ScopeChange struct {
	Kind     ScopeChangeKind    `json:"kind"`
	Key      string             `json:"key"`
	Item     ScopeItem          `json:"item"`
	Previous *ScopeItem         `json:"previous,omitempty"`
	Fields   []ScopeFieldChange `json:"fields,omitempty"`
}

// BountyRow is one severity row of a program's bounty table.
type BountyRow struct {
	Severity string  `json:"severity"`
	Range    bool    `json:"range,omitempty"`
	Min      float64 `json:"min,omitempty"`
	Max      float64 `json:"max,omitempty"`
	Amount   float64 `json:"amount,omitempty"`
	Label    string  `json:"label,omitempty"`
}

// BountyTable is a program's bounty table as read from the platform.
type BountyTable struct {
	Currency string      `json:"currency,omitempty"`
	UseRange bool        `json:"use_range,omitempty"`
	Rows     []BountyRow `json:"rows,omitempty"`
}

// CanonicalText renders the table in a stable line-per-severity form. The bounty
// diff compares this text, so the rendering must not change shape casually.
func (b BountyTable) CanonicalText() string {
	var sb strings.Builder
	for _, row := range b.Rows {
		sev := strings.ToUpper(strings.TrimSpace(row.Severity))
		if sev == "" {
			continue
		}
		amount := ""
		switch {
		case row.Range && (row.Min > 0 || row.Max > 0):
			amount = fmt.Sprintf("%s - %s", formatAmount(row.Min), formatAmount(row.Max))
		case row.Amount > 0:
			amount = formatAmount(row.Amount)
		default:
			amount = "not listed"
		}
		fmt.Fprintf(&sb, "%s: %s\n", sev, amount)
	}
	return sb.String()
}

func formatAmount(v float64) string {
	if v == 0 {
		return "0"
	}
	if v == float64(int64(v)) {
		return fmt.Sprintf("%d", int64(v))
	}
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", v), "0"), ".")
}

// SeverityStat is the disclosed mix for one severity, used by the stats page.
type SeverityStat struct {
	Severity      string  `json:"severity"`
	Reports       int     `json:"reports"`
	AverageBounty float64 `json:"average_bounty,omitempty"`
}

// ProgramStats holds the public program metrics the platform exposes.
type ProgramStats struct {
	CapturedAt            time.Time      `json:"captured_at"`
	ReportsReceived90d    int            `json:"reports_received_90d"`
	ResolvedReportCount   int            `json:"resolved_report_count"`
	AverageBountyLower    float64        `json:"average_bounty_lower"`
	AverageBountyUpper    float64        `json:"average_bounty_upper"`
	FirstResponseDays     float64        `json:"first_response_days"`
	BountyTimeDays        float64        `json:"bounty_time_days"`
	ResponseEfficiencyPct int            `json:"response_efficiency_pct"`
	Competitiveness       string         `json:"competitiveness,omitempty"`
	LastReportResolvedAt  *time.Time     `json:"last_report_resolved_at,omitempty"`
	SeverityMix           []SeverityStat `json:"severity_mix,omitempty"`
}

// Snapshot is one complete read of a program from a platform.
type Snapshot struct {
	Platform           string
	ExternalID         string
	Handle             string
	Name               string
	State              string
	SubmissionState    string
	OffersBounties     bool
	OpenScope          bool
	Private            bool
	Invited            bool
	StartedAcceptingAt *time.Time
	Policy             string
	BountyTable        BountyTable
	Scopes             []ScopeItem
	Stats              *ProgramStats
	// AccessKnown reports that the source could distinguish private/invited
	// engagements. The Hacker API does not expose those flags, so the poller
	// preserves the stored values instead of overwriting them with false.
	AccessKnown bool
	// OffersBountiesKnown reports that the listing itself knew whether the
	// program pays. The Hacker API's "Open Bug Bounty" type is ambiguous, so
	// the scope read supplies the authoritative value.
	OffersBountiesKnown bool
}

// BaselineAspects marks the parts of a program this instance has not yet read once.
// The first read of anything is a baseline, never a change: diffing it against the
// empty stored value is what reported a whole policy, bounty table or scope as
// "just edited". The zero value means every aspect already has a baseline, which is
// the steady state.
type BaselineAspects struct {
	Scope  bool
	Policy bool
	Bounty bool
	// State covers the submission state and the launch date.
	State bool
}

// PreviousState is what the store already knows about a program before a poll.
type PreviousState struct {
	// Snapshot is nil for a program this instance has never seen.
	Snapshot *Snapshot
	// Scopes are the scope entries currently stored as active.
	Scopes []ScopeItem
	// Baseline lists the aspects with no stored baseline yet; changes in them are
	// suppressed.
	Baseline BaselineAspects
	// PlatformBaseline is true while the platform itself is being indexed for the
	// first time, so a program first seen now was merely not known yet rather than
	// newly announced.
	PlatformBaseline bool
	// Now is the time of the read; zero means time.Now. Only launch recency uses it.
	Now time.Time
}

// Event kinds recorded in program history.
const (
	EventFirstSeen = "first_seen"
	// EventScopeBaselined records what a program's scope looked like when tracking
	// started. It anchors the history and is never news.
	EventScopeBaselined = "scope_baselined"
	EventLaunched       = "launched"
	EventPaused         = "paused"
	EventReopened       = "reopened"
	EventScopeChanged   = "scope_changed"
	EventPolicyChanged  = "policy_changed"
	EventBountyChanged  = "bounty_changed"
	EventInvited        = "invited"
)

// ChangeEvent is one recorded history entry: what changed, in one line, plus the
// detail payload (scope change lists, word diffs).
type ChangeEvent struct {
	Kind    string         `json:"kind"`
	Summary string         `json:"summary"`
	Payload map[string]any `json:"payload,omitempty"`
	// Baseline marks an event that anchors the history (tracking started, scope
	// baseline captured). Feeds and "changed" counts skip it.
	Baseline bool `json:"baseline,omitempty"`
}

// PlatformLabel is the display name of a platform id.
func PlatformLabel(platform string) string {
	switch platform {
	case PlatformHackerOne:
		return "HackerOne"
	case PlatformHackenProof:
		return "HackenProof"
	case PlatformBugcrowd:
		return "Bugcrowd"
	default:
		return platform
	}
}

// sortedScopes returns the items sorted by key, so diff output and payloads are
// deterministic regardless of the order the platform listed them in.
func sortedScopes(items []ScopeItem) []ScopeItem {
	out := make([]ScopeItem, len(items))
	copy(out, items)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}
