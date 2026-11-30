package notify

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Filter is the contract for the notification_channels.filter JSONB column: the
// filter conditions of one channel instance. Every field is optional and a missing
// value means "no filtering" -- that is exactly the fallback semantics for malformed
// configuration, see ParseFilter.
type Filter struct {
	// MinSeverity is the minimum severity gate (low/medium/high/critical); empty means
	// no gate.
	MinSeverity string `json:"min_severity"`
	// An empty TaskIDs / AssetIDs means unrestricted; otherwise the event must
	// intersect them.
	TaskIDs  []int64 `json:"task_ids"`
	AssetIDs []int64 `json:"asset_ids"`
	// An empty VulnClassInclude accepts everything; otherwise vulnclass must match one
	// of the keywords. Any VulnClassExclude match excludes the event (exclude wins over
	// include). Matching is a case-insensitive substring -- safer than regex, since a
	// bad user regex cannot silently disable the channel.
	VulnClassInclude []string `json:"vulnclass_include"`
	VulnClassExclude []string `json:"vulnclass_exclude"`
	// OnStatusChange decides whether this channel receives finding status-change
	// events (only meaningful in realtime mode).
	OnStatusChange bool `json:"on_status_change"`
	// OnProgramEvents opts this channel in to bounty program alerts (new assets, new
	// programs, reopened programs). Off by default, like OnStatusChange.
	OnProgramEvents bool `json:"on_program_events"`
	// ProgramPlatforms restricts program alerts to these platforms; empty means all.
	ProgramPlatforms []string `json:"program_platforms"`
	// ProgramBountyOnly drops alerts from programs that pay no bounty.
	ProgramBountyOnly bool `json:"program_bounty_only"`
}

// ParseFilter parses a channel filter configuration.
//
// **It never returns an error.** That is a deliberate design choice: malformed filter
// configuration always degrades to the zero-value Filter (= no filtering = everything
// matches), because for a vulnerability notification system **an extra push is far
// better than silently dropping a critical one**. Turning a parse failure into "push
// nothing" would hand the user a channel that looks configured and pushes nothing --
// the worst possible failure mode.
func ParseFilter(raw []byte) Filter {
	var f Filter
	if len(raw) == 0 {
		return f
	}
	// On a parse failure f keeps its zero value, i.e. no filtering.
	_ = json.Unmarshal(raw, &f)
	return f
}

// ValidMinSeverity reports whether s is a legal severity gate (the empty string means
// no gate).
func ValidMinSeverity(s string) bool {
	if s == "" {
		return true
	}
	_, ok := severityRank[s]
	return ok
}

// Validate checks the **value-constrained** fields of a filter configuration; call it
// when saving a channel.
//
// Why it has to be caught at write time: Match treats an unknown gate as
// `rank >= 0`, which is always true -- so a single typo in min_severity ("hgih") makes
// the filter **silently ineffective** and everything gets pushed. That direction
// agrees with this package's bias towards over-delivering rather than losing events,
// but the consequence is that the user believes they are filtering by severity while
// every finding is dumped into the group, with nothing indicating the mistake. That
// kind of silent degradation is exactly what should be blocked at the entrance.
//
// Note that Validate is only used on the **write** path. The read path keeps
// ParseFilter's lenient semantics, so bad values already sitting in historical data
// cannot make a channel unreadable.
func (f Filter) Validate() error {
	if !ValidMinSeverity(f.MinSeverity) {
		return fmt.Errorf("invalid minimum severity %q, allowed: low / medium / high / critical, or leave blank for no limit", f.MinSeverity)
	}
	// An unknown platform would never match, so the channel would silently receive no
	// program alert at all. It is checked even while program alerts are off, otherwise the
	// typo surfaces only when someone turns them on.
	for _, p := range f.ProgramPlatforms {
		if !ValidProgramPlatform(p) {
			return fmt.Errorf("unknown program platform %q, allowed: %s", p, strings.Join(programPlatforms, " / "))
		}
	}
	return nil
}

// Match decides whether an event should be delivered to a channel with these filter
// conditions.
//
// **It never returns an error**, for the same reason as ParseFilter: any internal
// anomaly counts as a match. Order of checks: event kind -> severity gate -> task and
// asset scope -> vulnerability class keywords. Bounty program events take their own path,
// see matchProgram.
func Match(f Filter, s Snapshot) bool {
	if IsProgramEvent(s.Kind) {
		return matchProgram(f, s)
	}
	// Status-change events only reach channels that opted in. Off by default, because
	// most people mean "a new finding" by "push", not a running commentary on every
	// status transition.
	if s.Kind == EventFindingStatusChanged && !f.OnStatusChange {
		return false
	}
	if !AtLeast(s.Severity, f.MinSeverity) {
		return false
	}
	if len(f.TaskIDs) > 0 && !slices.Contains(f.TaskIDs, s.TaskID) {
		return false
	}
	if len(f.AssetIDs) > 0 && !intersectsInt(f.AssetIDs, s.AssetIDs) {
		return false
	}
	// Exclusion wins: any exclude keyword is enough to drop the event, even if it also
	// matches the include list.
	if len(f.VulnClassExclude) > 0 && containsAnyFold(s.VulnClass, f.VulnClassExclude) {
		return false
	}
	if len(f.VulnClassInclude) > 0 && !containsAnyFold(s.VulnClass, f.VulnClassInclude) {
		return false
	}
	return true
}

// matchProgram is Match for bounty program events.
//
// They are opt-in like status changes: a channel set up for findings must not start
// receiving program alerts after an upgrade. Task, asset and vulnerability-class conditions
// are finding concepts and are skipped, because a program alert has none of those fields and
// every one of them would exclude it. The severity gate does apply, but an alert with no
// known severity passes it: unknown is not low, and dropping it would hide a real new asset
// behind a rating nobody assigned.
func matchProgram(f Filter, s Snapshot) bool {
	if !f.OnProgramEvents {
		return false
	}
	if !platformAllowed(f.ProgramPlatforms, s.Platform) {
		return false
	}
	if f.ProgramBountyOnly && !s.Bounty {
		return false
	}
	if sev := normalizeSeverity(s.Severity); sev != "" && !AtLeast(sev, f.MinSeverity) {
		return false
	}
	return true
}

// platformAllowed reports whether platform passes the allowed list. An empty list, or one
// holding only blanks, restricts nothing.
func platformAllowed(allowed []string, platform string) bool {
	restricted := false
	for _, p := range allowed {
		if p = normalizePlatform(p); p == "" {
			continue
		}
		restricted = true
		if p == normalizePlatform(platform) {
			return true
		}
	}
	return !restricted
}

func intersectsInt(a, b []int64) bool {
	// A linear scan is fine for small sets: both sides are "a few dozen hand-ticked
	// IDs", so building a map costs more than it saves.
	for _, v := range b {
		if slices.Contains(a, v) {
			return true
		}
	}
	return false
}

// containsAnyFold reports whether s contains any of keywords (case-insensitive).
func containsAnyFold(s string, keywords []string) bool {
	lower := strings.ToLower(s)
	for _, kw := range keywords {
		kw = strings.ToLower(strings.TrimSpace(kw))
		if kw != "" && strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}
