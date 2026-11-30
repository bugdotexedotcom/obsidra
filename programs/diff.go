package programs

import (
	"fmt"
	"strings"
	"time"
)

// DiffScopes compares two polls of a program's scope. Entries are matched by
// ScopeItem.Key, not by platform id: a re-listed asset keeps its identity and
// only its real attributes are diffed.
//
// The result is ordered added, then removed, then edited, sorted by key inside
// each group. Two polls that only differ in listing order therefore produce no
// changes, and repeated polls produce identical history rows.
func DiffScopes(previous, next []ScopeItem) []ScopeChange {
	previousByKey := indexScopes(previous)
	nextByKey := indexScopes(next)

	var changes []ScopeChange

	for _, item := range sortedScopes(next) {
		if _, known := previousByKey[item.Key()]; !known {
			changes = append(changes, ScopeChange{Kind: ScopeAdded, Key: item.Key(), Item: item})
		}
	}
	for _, item := range sortedScopes(previous) {
		if _, active := nextByKey[item.Key()]; !active {
			changes = append(changes, ScopeChange{Kind: ScopeRemoved, Key: item.Key(), Item: item})
		}
	}
	for _, item := range sortedScopes(next) {
		before, known := previousByKey[item.Key()]
		if !known {
			continue
		}
		fields := changedScopeFields(before, item)
		if len(fields) == 0 {
			continue
		}
		// Copy the previous item out of the map so the returned change owns its
		// data and callers can keep it in an event payload.
		beforeCopy := before
		changes = append(changes, ScopeChange{
			Kind:     ScopeEdited,
			Key:      item.Key(),
			Item:     item,
			Previous: &beforeCopy,
			Fields:   fields,
		})
	}

	return changes
}

func indexScopes(items []ScopeItem) map[string]ScopeItem {
	byKey := make(map[string]ScopeItem, len(items))
	for _, item := range items {
		byKey[item.Key()] = item
	}
	return byKey
}

// changedScopeFields reports the meaningful attribute changes between two polls
// of the same asset. CreatedAt, UpdatedAt and ExternalID are ignored because the
// platform rewrites them on every republish without the scope really changing,
// and reporting them would flood the history with non-events.
func changedScopeFields(before, after ScopeItem) []ScopeFieldChange {
	var fields []ScopeFieldChange

	if before.EligibleForBounty != after.EligibleForBounty {
		fields = append(fields, ScopeFieldChange{
			Field: "bounty eligible",
			From:  boolText(before.EligibleForBounty),
			To:    boolText(after.EligibleForBounty),
		})
	}
	if before.EligibleForSubmission != after.EligibleForSubmission {
		fields = append(fields, ScopeFieldChange{
			Field: "submission eligible",
			From:  boolText(before.EligibleForSubmission),
			To:    boolText(after.EligibleForSubmission),
		})
	}

	beforeSeverity := strings.TrimSpace(before.MaxSeverity)
	afterSeverity := strings.TrimSpace(after.MaxSeverity)
	if !strings.EqualFold(beforeSeverity, afterSeverity) {
		fields = append(fields, ScopeFieldChange{
			Field: "max severity",
			From:  beforeSeverity,
			To:    afterSeverity,
		})
	}

	beforeInstruction := collapseSpace(before.Instruction)
	afterInstruction := collapseSpace(after.Instruction)
	if beforeInstruction != afterInstruction {
		fields = append(fields, ScopeFieldChange{
			Field: "instruction",
			From:  beforeInstruction,
			To:    afterInstruction,
		})
	}

	return fields
}

func boolText(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

// collapseSpace trims the ends and turns every whitespace run into one space, so
// text comparisons ignore wrapping and indentation.
func collapseSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// maxDiffTokens caps the quadratic word diff. Past this size the LCS table costs
// more memory and latency than a policy diff is worth, so DiffWords falls back to
// a prefix/suffix comparison that still finds the changed region.
const maxDiffTokens = 4000

// DiffWords returns a word-level diff of previous and next.
//
// A word is a run of non-space characters; whitespace only separates words and
// is normalised to single spaces, so reflowing a paragraph is not a change. Each
// segment holds whole words joined by single spaces, and adjacent segments are
// separated by one space when rendered.
func DiffWords(previous, next string) TextDiff {
	before := strings.Fields(previous)
	after := strings.Fields(next)

	var (
		segments []DiffSegment
		added    int
		removed  int
	)
	if len(before) > maxDiffTokens || len(after) > maxDiffTokens {
		segments, added, removed = trimmedWordDiff(before, after)
	} else {
		segments, added, removed = lcsWordDiff(before, after)
	}
	// Emit one empty equal segment instead of nothing: the renderer always gets
	// a segment list and never has to special-case an empty diff.
	if len(segments) == 0 {
		segments = []DiffSegment{{Op: DiffEqual, Text: ""}}
	}

	return TextDiff{
		Segments: segments,
		Added:    added,
		Removed:  removed,
		Changed:  added > 0 || removed > 0,
	}
}

// DiffBountyTable diffs the canonical rendering of two bounty tables, so an
// edited amount reads as a changed row rather than a replaced table.
func DiffBountyTable(previous, next BountyTable) TextDiff {
	return DiffWords(previous.CanonicalText(), next.CanonicalText())
}

// lcsWordDiff is the exact word diff: one longest common subsequence of the two
// token streams, with the gaps between matches emitted as deletions and then
// insertions so the output reads like a unified diff.
func lcsWordDiff(before, after []string) ([]DiffSegment, int, int) {
	beforeIDs, afterIDs := internWords(before, after)
	matches := lcsMatches(beforeIDs, afterIDs)

	builder := &segmentBuilder{}
	added, removed := 0, 0
	beforeAt, afterAt := 0, 0

	for _, match := range matches {
		if match.before > beforeAt {
			builder.add(DiffDelete, before[beforeAt:match.before])
			removed += match.before - beforeAt
		}
		if match.after > afterAt {
			builder.add(DiffInsert, after[afterAt:match.after])
			added += match.after - afterAt
		}
		builder.add(DiffEqual, before[match.before:match.before+1])
		beforeAt, afterAt = match.before+1, match.after+1
	}
	if beforeAt < len(before) {
		builder.add(DiffDelete, before[beforeAt:])
		removed += len(before) - beforeAt
	}
	if afterAt < len(after) {
		builder.add(DiffInsert, after[afterAt:])
		added += len(after) - afterAt
	}

	return builder.segments, added, removed
}

// trimmedWordDiff is the fallback for texts too large for the LCS. It keeps the
// common prefix and suffix and reports the differing middle as one deleted run
// and one inserted run: cheaper than LCS, and enough to describe a rewrite.
func trimmedWordDiff(before, after []string) ([]DiffSegment, int, int) {
	prefix := 0
	for prefix < len(before) && prefix < len(after) && before[prefix] == after[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(before)-prefix && suffix < len(after)-prefix &&
		before[len(before)-1-suffix] == after[len(after)-1-suffix] {
		suffix++
	}

	builder := &segmentBuilder{}
	builder.add(DiffEqual, before[:prefix])
	builder.add(DiffDelete, before[prefix:len(before)-suffix])
	builder.add(DiffInsert, after[prefix:len(after)-suffix])
	builder.add(DiffEqual, before[len(before)-suffix:])

	added := len(after) - prefix - suffix
	removed := len(before) - prefix - suffix
	return builder.segments, added, removed
}

// segmentBuilder coalesces consecutive runs with the same op into one segment so
// the diff does not grow beyond the number of alternating runs.
type segmentBuilder struct {
	segments []DiffSegment
}

func (b *segmentBuilder) add(op DiffOp, words []string) {
	if len(words) == 0 {
		return
	}
	text := strings.Join(words, " ")
	if last := len(b.segments) - 1; last >= 0 && b.segments[last].Op == op {
		b.segments[last].Text += " " + text
		return
	}
	b.segments = append(b.segments, DiffSegment{Op: op, Text: text})
}

// internWords maps tokens to ids so the quadratic LCS compares ints rather than
// strings. Equal tokens get the same id on both sides.
func internWords(before, after []string) ([]int32, []int32) {
	ids := make(map[string]int32, len(before)+len(after))
	encode := func(tokens []string) []int32 {
		out := make([]int32, len(tokens))
		for i, token := range tokens {
			id, seen := ids[token]
			if !seen {
				id = int32(len(ids))
				ids[token] = id
			}
			out[i] = id
		}
		return out
	}
	beforeIDs := encode(before)
	afterIDs := encode(after)
	return beforeIDs, afterIDs
}

// wordMatch is the position of one matched token in both streams.
type wordMatch struct {
	before int
	after  int
}

// lcsMatches returns the index pairs of one longest common subsequence of the
// two token streams. Common prefixes and suffixes are matched first, so only the
// part that actually differs reaches the quadratic search.
func lcsMatches(before, after []int32) []wordMatch {
	prefix := 0
	for prefix < len(before) && prefix < len(after) && before[prefix] == after[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(before)-prefix && suffix < len(after)-prefix &&
		before[len(before)-1-suffix] == after[len(after)-1-suffix] {
		suffix++
	}

	matches := make([]wordMatch, 0, prefix+suffix)
	for i := 0; i < prefix; i++ {
		matches = append(matches, wordMatch{before: i, after: i})
	}
	lcsRecursive(before[prefix:len(before)-suffix], after[prefix:len(after)-suffix], prefix, prefix, &matches)
	for i := 0; i < suffix; i++ {
		matches = append(matches, wordMatch{
			before: len(before) - suffix + i,
			after:  len(after) - suffix + i,
		})
	}
	return matches
}

// lcsRecursive splits the problem at the middle token of before and picks the
// split of after that preserves the best combined LCS length, then recurses on
// both halves. This is Hirschberg's construction: the same O(n*m) time as a full
// table but linear memory, so a long policy cannot exhaust the heap.
func lcsRecursive(before, after []int32, beforeOffset, afterOffset int, matches *[]wordMatch) {
	if len(before) == 0 || len(after) == 0 {
		return
	}
	if len(before) == 1 {
		for i, token := range after {
			if token == before[0] {
				*matches = append(*matches, wordMatch{before: beforeOffset, after: afterOffset + i})
				return
			}
		}
		return
	}

	mid := len(before) / 2
	head := lcsLengths(before[:mid], after)
	tail := lcsLengthsFromEnd(before[mid:], after)

	split := 0
	best := -1
	for i := 0; i <= len(after); i++ {
		if score := head[i] + tail[len(after)-i]; score > best {
			best = score
			split = i
		}
	}

	lcsRecursive(before[:mid], after[:split], beforeOffset, afterOffset, matches)
	lcsRecursive(before[mid:], after[split:], beforeOffset+mid, afterOffset+split, matches)
}

// lcsLengths returns the last row of the LCS table of before and after:
// row[i] is the LCS length of before and after[:i].
func lcsLengths(before, after []int32) []int {
	previous := make([]int, len(after)+1)
	current := make([]int, len(after)+1)
	for i := range before {
		current[0] = 0
		for j := range after {
			switch {
			case before[i] == after[j]:
				current[j+1] = previous[j] + 1
			case previous[j+1] >= current[j]:
				current[j+1] = previous[j+1]
			default:
				current[j+1] = current[j]
			}
		}
		previous, current = current, previous
	}
	return previous
}

// lcsLengthsFromEnd is lcsLengths over the reversed streams: row[i] is the LCS
// length of before and after[len(after)-i:].
func lcsLengthsFromEnd(before, after []int32) []int {
	previous := make([]int, len(after)+1)
	current := make([]int, len(after)+1)
	for i := len(before) - 1; i >= 0; i-- {
		current[0] = 0
		for j := len(after) - 1; j >= 0; j-- {
			reversed := len(after) - j
			switch {
			case before[i] == after[j]:
				current[reversed] = previous[reversed-1] + 1
			case previous[reversed] >= current[reversed-1]:
				current[reversed] = previous[reversed]
			default:
				current[reversed] = current[reversed-1]
			}
		}
		previous, current = current, previous
	}
	return previous
}

// DetectChanges returns the history events describing how next differs from
// prev, in a fixed order so a program's history reads consistently across polls.
//
// The first read of anything is a baseline, never a change. A program this instance
// has never polled records only first_seen; an aspect listed in prev.Baseline (state,
// policy, bounty table, scope) has never been read before, so its stored value is
// empty and diffing against it would report the whole thing as just edited.
func DetectChanges(prev PreviousState, next Snapshot) []ChangeEvent {
	if prev.Snapshot == nil {
		return []ChangeEvent{FirstSeen(next, prev.PlatformBaseline)}
	}

	before := prev.Snapshot
	var events []ChangeEvent

	if !prev.Baseline.State {
		now := prev.Now
		if now.IsZero() {
			now = time.Now()
		}
		if before.StartedAcceptingAt == nil && next.StartedAcceptingAt != nil &&
			now.Sub(*next.StartedAcceptingAt) <= launchNewsWindow {
			started := next.StartedAcceptingAt.UTC()
			events = append(events, ChangeEvent{
				Kind:    EventLaunched,
				Summary: "Started accepting submissions on " + started.Format("2006-01-02"),
				Payload: map[string]any{"started_accepting_at": started.Format(time.RFC3339)},
			})
		}

		beforeState := normalizeState(before.SubmissionState)
		nextState := normalizeState(next.SubmissionState)
		switch {
		case beforeState != "" && beforeState != "paused" && nextState == "paused":
			// An unknown previous state is not a change: the first time a platform
			// tells us a program is paused must not read as it having just paused.
			events = append(events, ChangeEvent{
				Kind:    EventPaused,
				Summary: "Submissions paused",
				Payload: map[string]any{"from": beforeState, "to": nextState},
			})
		case beforeState != "open" && beforeState != "" && nextState == "open":
			// Covers both a paused program that went back to open and a closed one
			// that reopened. An unknown previous state is not a change we can claim.
			events = append(events, ChangeEvent{
				Kind:    EventReopened,
				Summary: "Submissions reopened",
				Payload: map[string]any{"from": beforeState, "to": nextState},
			})
		}
	}

	if !prev.Baseline.Policy {
		policyDiff := DiffWords(before.Policy, next.Policy)
		if before.Policy != next.Policy && policyDiff.Changed {
			events = append(events, ChangeEvent{
				Kind:    EventPolicyChanged,
				Summary: fmt.Sprintf("Policy edited (+%d -%d words)", policyDiff.Added, policyDiff.Removed),
				Payload: map[string]any{
					"diff":    policyDiff,
					"added":   policyDiff.Added,
					"removed": policyDiff.Removed,
				},
			})
		}
	}

	if !prev.Baseline.Bounty {
		bountyDiff := DiffBountyTable(before.BountyTable, next.BountyTable)
		if bountyDiff.Changed {
			events = append(events, ChangeEvent{
				Kind:    EventBountyChanged,
				Summary: fmt.Sprintf("Bounty table changed (+%d -%d words)", bountyDiff.Added, bountyDiff.Removed),
				Payload: map[string]any{
					"diff": bountyDiff,
					// Both sides travel with the event so the history can show row by
					// row deltas without re-deriving them from a text diff.
					"before": before.BountyTable,
					"table":  next.BountyTable,
				},
			})
		}
	}

	if !prev.Baseline.Scope {
		scopeChanges := DiffScopes(prev.Scopes, next.Scopes)
		if len(scopeChanges) > 0 {
			added, removed, edited := splitScopeChanges(scopeChanges)
			events = append(events, ChangeEvent{
				Kind:    EventScopeChanged,
				Summary: scopeSummary(len(added), len(removed), len(edited)),
				Payload: map[string]any{
					"added":         added,
					"removed":       removed,
					"edited":        edited,
					"added_count":   len(added),
					"removed_count": len(removed),
					"edited_count":  len(edited),
				},
			})
		}
	}

	return events
}

// launchNewsWindow is how recent a launch date must be to count as a launch event.
const launchNewsWindow = 7 * 24 * time.Hour

// FirstSeen records that a program entered this instance's inventory. Found while
// its platform was being indexed for the first time it only anchors the history
// ("Tracking started"); found afterwards it is a program the platform just announced.
func FirstSeen(next Snapshot, platformBaseline bool) ChangeEvent {
	summary := "Tracking started"
	if !platformBaseline {
		summary = "New program discovered"
		if next.Platform != "" {
			summary += " on " + PlatformLabel(next.Platform)
		}
	}
	return ChangeEvent{
		Kind:     EventFirstSeen,
		Summary:  summary,
		Baseline: platformBaseline,
		Payload: map[string]any{
			"handle":   next.Handle,
			"name":     next.Name,
			"state":    next.State,
			"baseline": platformBaseline,
		},
	}
}

// normalizeState lower-cases and trims a platform state so comparisons do not
// depend on the platform's casing or padding.
func normalizeState(state string) string {
	return strings.ToLower(strings.TrimSpace(state))
}

// splitScopeChanges groups a scope diff by kind for the history payload. The
// lists are allocated even when empty so the payload marshals to [] and not null.
func splitScopeChanges(changes []ScopeChange) (added []ScopeItem, removed []ScopeItem, edited []ScopeChange) {
	added = make([]ScopeItem, 0, len(changes))
	removed = make([]ScopeItem, 0, len(changes))
	edited = make([]ScopeChange, 0, len(changes))
	for _, change := range changes {
		switch change.Kind {
		case ScopeAdded:
			added = append(added, change.Item)
		case ScopeRemoved:
			removed = append(removed, change.Item)
		case ScopeEdited:
			edited = append(edited, change)
		}
	}
	return added, removed, edited
}

// scopeSummaryWithReadds is scopeSummary plus the re-added count, in the order
// added, re-added, removed, edited.
func scopeSummaryWithReadds(added, readded, removed, edited int) string {
	parts := make([]string, 0, 4)
	if added > 0 {
		parts = append(parts, fmt.Sprintf("%d added", added))
	}
	if readded > 0 {
		parts = append(parts, fmt.Sprintf("%d re-added", readded))
	}
	if removed > 0 {
		parts = append(parts, fmt.Sprintf("%d removed", removed))
	}
	if edited > 0 {
		parts = append(parts, fmt.Sprintf("%d edited", edited))
	}
	return "Scope: " + strings.Join(parts, ", ")
}

// scopeBaselineSummary renders "Scope baseline: 34 assets (12 bounty eligible)".
func scopeBaselineSummary(sum ScopeSummary) string {
	noun := "assets"
	if sum.Total == 1 {
		noun = "asset"
	}
	return fmt.Sprintf("Scope baseline: %d %s (%d bounty eligible)", sum.Total, noun, sum.BountyEligible)
}

// scopeSummary renders "Scope: 3 added, 1 removed, 2 edited" with only the parts
// that actually changed.
func scopeSummary(added, removed, edited int) string {
	parts := make([]string, 0, 3)
	if added > 0 {
		parts = append(parts, fmt.Sprintf("%d added", added))
	}
	if removed > 0 {
		parts = append(parts, fmt.Sprintf("%d removed", removed))
	}
	if edited > 0 {
		parts = append(parts, fmt.Sprintf("%d edited", edited))
	}
	return "Scope: " + strings.Join(parts, ", ")
}
