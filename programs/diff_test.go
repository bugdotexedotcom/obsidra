package programs

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode"
)

// testScope builds a scope item with the attributes diff tests usually vary.
func testScope(identifier string) ScopeItem {
	return ScopeItem{
		AssetType:             "url",
		Identifier:            identifier,
		EligibleForBounty:     true,
		EligibleForSubmission: true,
		MaxSeverity:           "critical",
	}
}

// testProgramSnapshot builds a complete poll result to mutate per test case.
func testProgramSnapshot() Snapshot {
	return Snapshot{
		Platform:        PlatformHackerOne,
		ExternalID:      "42",
		Handle:          "acme",
		Name:            "Acme Security",
		State:           "public_mode",
		SubmissionState: "open",
		OffersBounties:  true,
		Policy:          "Do not test production. Report with proof.",
		BountyTable: BountyTable{
			Currency: "usd",
			Rows:     []BountyRow{{Severity: "critical", Amount: 5000}},
		},
		Scopes: []ScopeItem{testScope("https://a.example")},
	}
}

func TestDiffScopes(t *testing.T) {
	base := testScope("https://a.example")

	reflowed := base
	reflowed.Instruction = "Report with proof of concept."
	beforeReflow := base
	beforeReflow.Instruction = "  Report\nwith   proof of concept.  "

	bookkeeping := base
	bookkeeping.ExternalID = "scope-2"
	bookkeeping.CreatedAt = time.Unix(1700000000, 0)
	bookkeeping.UpdatedAt = time.Unix(1700003600, 0)

	editedBefore := testScope("https://a.example")
	editedAfter := editedBefore
	editedAfter.MaxSeverity = "high"

	removedItem := testScope("https://c.example")
	addedB := testScope("https://b.example")
	addedD := testScope("https://d.example")

	tests := []struct {
		name     string
		previous []ScopeItem
		next     []ScopeItem
		want     []string
	}{
		{
			name:     "no change",
			previous: []ScopeItem{base},
			next:     []ScopeItem{base},
			want:     nil,
		},
		{
			name:     "bookkeeping only",
			previous: []ScopeItem{base},
			next:     []ScopeItem{bookkeeping},
			want:     nil,
		},
		{
			name:     "instruction reflow only",
			previous: []ScopeItem{beforeReflow},
			next:     []ScopeItem{reflowed},
			want:     nil,
		},
		{
			name:     "added",
			previous: []ScopeItem{base},
			next:     []ScopeItem{base, addedB},
			want:     []string{"scope_added url https://b.example"},
		},
		{
			name:     "removed",
			previous: []ScopeItem{base, removedItem},
			next:     []ScopeItem{base},
			want:     []string{"scope_removed url https://c.example"},
		},
		{
			name:     "edited",
			previous: []ScopeItem{editedBefore},
			next:     []ScopeItem{editedAfter},
			want:     []string{"scope_edited url https://a.example [max severity]"},
		},
		{
			name:     "groups are sorted",
			previous: []ScopeItem{removedItem, editedBefore},
			next:     []ScopeItem{addedD, editedAfter, addedB},
			want: []string{
				"scope_added url https://b.example",
				"scope_added url https://d.example",
				"scope_removed url https://c.example",
				"scope_edited url https://a.example [max severity]",
			},
		},
		{
			name:     "reordered only",
			previous: []ScopeItem{addedB, editedBefore},
			next:     []ScopeItem{editedBefore, addedB},
			want:     nil,
		},
		{
			name:     "key normalises case and space",
			previous: []ScopeItem{{AssetType: "URL ", Identifier: "https://a.example"}},
			next:     []ScopeItem{{AssetType: "url", Identifier: "https://a.example "}},
			want:     nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			changes := DiffScopes(test.previous, test.next)
			if got := changeLabels(changes); len(got) != len(test.want) {
				t.Fatalf("changes = %v, want %v", got, test.want)
			} else if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("changes = %v, want %v", got, test.want)
			}
		})
	}
}

// TestDiffScopesEditFields pins the full edited change, including the previous
// item snapshot and the from/to spellings the history UI shows.
func TestDiffScopesEditFields(t *testing.T) {
	before := testScope("https://b.example")
	before.Instruction = "Report   with\nproof of concept."

	after := before
	after.ExternalID = "scope-77"
	after.UpdatedAt = time.Unix(1700000000, 0)
	after.EligibleForBounty = false
	after.EligibleForSubmission = false
	after.MaxSeverity = "high"
	after.Instruction = "Report with a working proof of concept."

	changes := DiffScopes([]ScopeItem{before}, []ScopeItem{after})
	if len(changes) != 1 {
		t.Fatalf("got %d changes, want 1", len(changes))
	}

	change := changes[0]
	if change.Kind != ScopeEdited {
		t.Fatalf("kind = %q, want %q", change.Kind, ScopeEdited)
	}
	if change.Key != after.Key() {
		t.Fatalf("key = %q, want %q", change.Key, after.Key())
	}
	if !reflect.DeepEqual(change.Item, after) {
		t.Fatalf("item = %+v, want the next item %+v", change.Item, after)
	}
	if change.Previous == nil || !reflect.DeepEqual(*change.Previous, before) {
		t.Fatalf("previous = %+v, want the previous item %+v", change.Previous, before)
	}

	wantFields := []ScopeFieldChange{
		{Field: "bounty eligible", From: "true", To: "false"},
		{Field: "submission eligible", From: "true", To: "false"},
		{Field: "max severity", From: "critical", To: "high"},
		{Field: "instruction", From: "Report with proof of concept.", To: "Report with a working proof of concept."},
	}
	if !reflect.DeepEqual(change.Fields, wantFields) {
		t.Fatalf("fields = %+v, want %+v", change.Fields, wantFields)
	}
}

func TestDiffScopesOrderIsDeterministic(t *testing.T) {
	a := testScope("https://a.example")
	b := testScope("https://b.example")
	c := testScope("https://c.example")

	first := DiffScopes([]ScopeItem{c, a}, []ScopeItem{b, a})
	second := DiffScopes([]ScopeItem{a, c}, []ScopeItem{a, b})
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("DiffScopes depends on input order:\n%+v\n%+v", first, second)
	}

	want := []string{
		"scope_added url https://b.example",
		"scope_removed url https://c.example",
	}
	if got := changeLabels(first); !reflect.DeepEqual(got, want) {
		t.Fatalf("changes = %v, want %v", got, want)
	}
}

func TestDiffWords(t *testing.T) {
	tests := []struct {
		name     string
		previous string
		next     string
		want     []DiffSegment
		added    int
		removed  int
	}{
		{
			name:     "identical",
			previous: "the quick brown fox",
			next:     "the quick brown fox",
			want:     []DiffSegment{{Op: DiffEqual, Text: "the quick brown fox"}},
		},
		{
			name:     "whitespace only",
			previous: "the  quick\tbrown\nfox ",
			next:     "the quick brown fox",
			want:     []DiffSegment{{Op: DiffEqual, Text: "the quick brown fox"}},
		},
		{
			name:     "insertion",
			previous: "the quick fox",
			next:     "the quick brown fox",
			want: []DiffSegment{
				{Op: DiffEqual, Text: "the quick"},
				{Op: DiffInsert, Text: "brown"},
				{Op: DiffEqual, Text: "fox"},
			},
			added: 1,
		},
		{
			name:     "deletion",
			previous: "the quick brown fox",
			next:     "the quick fox",
			want: []DiffSegment{
				{Op: DiffEqual, Text: "the quick"},
				{Op: DiffDelete, Text: "brown"},
				{Op: DiffEqual, Text: "fox"},
			},
			removed: 1,
		},
		{
			name:     "mixed",
			previous: "the quick brown fox",
			next:     "the slow brown dog",
			want: []DiffSegment{
				{Op: DiffEqual, Text: "the"},
				{Op: DiffDelete, Text: "quick"},
				{Op: DiffInsert, Text: "slow"},
				{Op: DiffEqual, Text: "brown"},
				{Op: DiffDelete, Text: "fox"},
				{Op: DiffInsert, Text: "dog"},
			},
			added:   2,
			removed: 2,
		},
		{
			name:     "empty previous",
			previous: "",
			next:     "hello world",
			want:     []DiffSegment{{Op: DiffInsert, Text: "hello world"}},
			added:    2,
		},
		{
			name:     "both empty",
			previous: "",
			next:     "",
			want:     []DiffSegment{{Op: DiffEqual, Text: ""}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			diff := DiffWords(test.previous, test.next)

			if !reflect.DeepEqual(diff.Segments, test.want) {
				t.Fatalf("segments = %+v, want %+v", diff.Segments, test.want)
			}
			if diff.Added != test.added {
				t.Fatalf("added = %d, want %d", diff.Added, test.added)
			}
			if diff.Removed != test.removed {
				t.Fatalf("removed = %d, want %d", diff.Removed, test.removed)
			}
			if wantChanged := test.added > 0 || test.removed > 0; diff.Changed != wantChanged {
				t.Fatalf("changed = %v, want %v", diff.Changed, wantChanged)
			}

			// Summary is rendered from these counts, so it must agree with them.
			if diff.Changed {
				want := fmt.Sprintf("+%d -%d words", test.added, test.removed)
				if got := diff.Summary(); got != want {
					t.Fatalf("summary = %q, want %q", got, want)
				}
			} else if got := diff.Summary(); got != "no change" {
				t.Fatalf("summary = %q, want %q", got, "no change")
			}

			assertDiffReconstructs(t, test.previous, test.next, diff)
		})
	}
}

// TestDiffWordsTokenLimitFallback covers the guard: past maxDiffTokens the diff
// must stay cheap and still describe the changed middle.
func TestDiffWordsTokenLimitFallback(t *testing.T) {
	const tokens = 5000
	before := make([]string, tokens)
	after := make([]string, tokens)
	for i := range before {
		before[i] = fmt.Sprintf("w%d", i)
		after[i] = before[i]
	}
	after[tokens/2] = "changed"

	previousText := strings.Join(before, " ")
	nextText := strings.Join(after, " ")
	diff := DiffWords(previousText, nextText)

	if !diff.Changed {
		t.Fatal("changed = false, want true")
	}
	if diff.Added != 1 || diff.Removed != 1 {
		t.Fatalf("added/removed = %d/%d, want 1/1", diff.Added, diff.Removed)
	}
	wantOps := []DiffOp{DiffEqual, DiffDelete, DiffInsert, DiffEqual}
	if len(diff.Segments) != len(wantOps) {
		t.Fatalf("got %d segments, want %d: ops %v", len(diff.Segments), len(wantOps), segmentOps(diff.Segments))
	}
	for i, want := range wantOps {
		if diff.Segments[i].Op != want {
			t.Fatalf("segment %d op = %q, want %q", i, diff.Segments[i].Op, want)
		}
	}
	if got := len(strings.Fields(diff.Segments[0].Text)); got != tokens/2 {
		t.Fatalf("equal prefix has %d words, want %d", got, tokens/2)
	}
	if got := len(strings.Fields(diff.Segments[3].Text)); got != tokens/2-1 {
		t.Fatalf("equal suffix has %d words, want %d", got, tokens/2-1)
	}

	assertDiffReconstructs(t, previousText, nextText, diff)

	// Identical oversized texts must still report no change in one segment.
	same := DiffWords(previousText, previousText)
	if same.Changed || same.Added != 0 || same.Removed != 0 {
		t.Fatalf("identical texts diffed as changed: %+v", same)
	}
	if len(same.Segments) != 1 || same.Segments[0].Op != DiffEqual {
		t.Fatalf("identical texts produced %v, want one equal segment", segmentOps(same.Segments))
	}
}

func TestDiffBountyTable(t *testing.T) {
	base := BountyTable{
		Currency: "usd",
		Rows: []BountyRow{
			{Severity: "critical", Range: true, Min: 2500, Max: 5000},
			{Severity: "high", Amount: 1000},
		},
	}
	bumped := BountyTable{
		Currency: "usd",
		Rows: []BountyRow{
			{Severity: "critical", Range: true, Min: 2500, Max: 8000},
			{Severity: "high", Amount: 1000},
		},
	}
	withNewRow := BountyTable{
		Currency: "usd",
		Rows: []BountyRow{
			{Severity: "critical", Range: true, Min: 2500, Max: 5000},
			{Severity: "high", Amount: 1000},
			{Severity: "medium", Amount: 500},
		},
	}

	tests := []struct {
		name     string
		previous BountyTable
		next     BountyTable
		want     bool
		added    int
		removed  int
	}{
		{name: "unchanged", previous: base, next: base},
		{name: "amount changed", previous: base, next: bumped, want: true, added: 1, removed: 1},
		{name: "row added", previous: base, next: withNewRow, want: true, added: 2},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			diff := DiffBountyTable(test.previous, test.next)
			if diff.Changed != test.want {
				t.Fatalf("changed = %v, want %v (summary %q)", diff.Changed, test.want, diff.Summary())
			}
			if diff.Added != test.added || diff.Removed != test.removed {
				t.Fatalf("added/removed = %d/%d, want %d/%d", diff.Added, diff.Removed, test.added, test.removed)
			}
			assertDiffReconstructs(t, test.previous.CanonicalText(), test.next.CanonicalText(), diff)
		})
	}
}

func TestDetectChanges(t *testing.T) {
	launchedAt := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

	base := testProgramSnapshot()
	notLaunched := base
	launched := base
	launched.StartedAcceptingAt = &launchedAt

	paused := base
	paused.SubmissionState = "paused"
	closed := base
	closed.SubmissionState = "closed"
	unknownState := base
	unknownState.SubmissionState = ""

	reflowedPolicy := base
	reflowedPolicy.Policy = "Do not test production.\nReport with proof."
	editedPolicy := base
	editedPolicy.Policy = "New policy line."

	bumpedBounty := base
	bumpedBounty.BountyTable = BountyTable{
		Currency: "usd",
		Rows:     []BountyRow{{Severity: "critical", Amount: 9000}},
	}

	extraScope := base
	extraScope.Scopes = []ScopeItem{testScope("https://a.example"), testScope("https://b.example")}
	retieredScope := testScope("https://a.example")
	retieredScope.MaxSeverity = "high"
	editedScope := base
	editedScope.Scopes = []ScopeItem{retieredScope}

	tests := []struct {
		name  string
		prev  PreviousState
		next  Snapshot
		want  []string
		check func(t *testing.T, events []ChangeEvent)
	}{
		{
			name: "new program",
			prev: PreviousState{},
			next: base,
			want: []string{EventFirstSeen},
			check: func(t *testing.T, events []ChangeEvent) {
				payload := events[0].Payload
				if payload["handle"] != "acme" || payload["name"] != "Acme Security" || payload["state"] != "public_mode" {
					t.Fatalf("payload = %+v, want handle/name/state of the program", payload)
				}
			},
		},
		{
			name: "launched",
			prev: PreviousState{Snapshot: &notLaunched, Scopes: notLaunched.Scopes},
			next: launched,
			want: []string{EventLaunched},
			check: func(t *testing.T, events []ChangeEvent) {
				if !strings.Contains(events[0].Summary, "2026-03-01") {
					t.Fatalf("summary = %q, want the launch date", events[0].Summary)
				}
			},
		},
		{
			name: "paused",
			prev: PreviousState{Snapshot: &base, Scopes: base.Scopes},
			next: paused,
			want: []string{EventPaused},
		},
		{
			name: "reopened from paused",
			prev: PreviousState{Snapshot: &paused, Scopes: paused.Scopes},
			next: base,
			want: []string{EventReopened},
		},
		{
			name: "reopened from closed",
			prev: PreviousState{Snapshot: &closed, Scopes: closed.Scopes},
			next: base,
			want: []string{EventReopened},
		},
		{
			name: "open from unknown state",
			prev: PreviousState{Snapshot: &unknownState, Scopes: unknownState.Scopes},
			next: base,
			want: nil,
		},
		{
			name: "unchanged",
			prev: PreviousState{Snapshot: &base, Scopes: base.Scopes},
			next: base,
			want: nil,
		},
		{
			name: "policy reflow only",
			prev: PreviousState{Snapshot: &base, Scopes: base.Scopes},
			next: reflowedPolicy,
			want: nil,
		},
		{
			name: "policy changed",
			prev: PreviousState{Snapshot: &base, Scopes: base.Scopes},
			next: editedPolicy,
			want: []string{EventPolicyChanged},
			check: func(t *testing.T, events []ChangeEvent) {
				event := events[0]
				if event.Summary != "Policy edited (+3 -7 words)" {
					t.Fatalf("summary = %q, want the word counts", event.Summary)
				}
				diff, ok := event.Payload["diff"].(TextDiff)
				if !ok || !diff.Changed || diff.Added != 3 || diff.Removed != 7 {
					t.Fatalf("payload diff = %+v, want a changed 3/7 diff", event.Payload["diff"])
				}
				if event.Payload["added"] != 3 || event.Payload["removed"] != 7 {
					t.Fatalf("payload counts = %v/%v, want 3/7", event.Payload["added"], event.Payload["removed"])
				}
			},
		},
		{
			name: "bounty changed",
			prev: PreviousState{Snapshot: &base, Scopes: base.Scopes},
			next: bumpedBounty,
			want: []string{EventBountyChanged},
			check: func(t *testing.T, events []ChangeEvent) {
				event := events[0]
				if event.Summary != "Bounty table changed (+1 -1 words)" {
					t.Fatalf("summary = %q, want the word counts", event.Summary)
				}
				diff, ok := event.Payload["diff"].(TextDiff)
				if !ok || !diff.Changed {
					t.Fatalf("payload diff = %+v, want a changed diff", event.Payload["diff"])
				}
				table, ok := event.Payload["table"].(BountyTable)
				if !ok || !reflect.DeepEqual(table, bumpedBounty.BountyTable) {
					t.Fatalf("payload table = %+v, want %+v", event.Payload["table"], bumpedBounty.BountyTable)
				}
			},
		},
		{
			name: "scope added",
			prev: PreviousState{Snapshot: &base, Scopes: base.Scopes},
			next: extraScope,
			want: []string{EventScopeChanged},
			check: func(t *testing.T, events []ChangeEvent) {
				event := events[0]
				if event.Summary != "Scope: 1 added" {
					t.Fatalf("summary = %q, want %q", event.Summary, "Scope: 1 added")
				}
				if got := len(event.Payload["added"].([]ScopeItem)); got != 1 {
					t.Fatalf("payload added = %d, want 1", got)
				}
				if got := len(event.Payload["removed"].([]ScopeItem)); got != 0 {
					t.Fatalf("payload removed = %d, want 0", got)
				}
				if got := len(event.Payload["edited"].([]ScopeChange)); got != 0 {
					t.Fatalf("payload edited = %d, want 0", got)
				}
				if event.Payload["added_count"] != 1 || event.Payload["removed_count"] != 0 || event.Payload["edited_count"] != 0 {
					t.Fatalf("payload counts = %v/%v/%v, want 1/0/0",
						event.Payload["added_count"], event.Payload["removed_count"], event.Payload["edited_count"])
				}
			},
		},
		{
			name: "scope edited",
			prev: PreviousState{Snapshot: &base, Scopes: base.Scopes},
			next: editedScope,
			want: []string{EventScopeChanged},
			check: func(t *testing.T, events []ChangeEvent) {
				event := events[0]
				if event.Summary != "Scope: 1 edited" {
					t.Fatalf("summary = %q, want %q", event.Summary, "Scope: 1 edited")
				}
				edited := event.Payload["edited"].([]ScopeChange)
				if len(edited) != 1 || len(edited[0].Fields) != 1 || edited[0].Fields[0].Field != "max severity" {
					t.Fatalf("payload edited = %+v, want one max severity field", edited)
				}
			},
		},
		{
			name: "combination keeps the event order",
			prev: PreviousState{Snapshot: &base, Scopes: base.Scopes},
			next: func() Snapshot {
				next := base
				next.StartedAcceptingAt = &launchedAt
				next.Policy = "New policy line."
				next.BountyTable = bumpedBounty.BountyTable
				next.Scopes = append([]ScopeItem{}, base.Scopes...)
				next.Scopes = append(next.Scopes, testScope("https://b.example"))
				return next
			}(),
			want: []string{EventLaunched, EventPolicyChanged, EventBountyChanged, EventScopeChanged},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// Launch events only count when recent, so the read happens the day after the
			// fixed launch date these cases use.
			prev := test.prev
			prev.Now = launchedAt.Add(24 * time.Hour)
			events := DetectChanges(prev, test.next)

			kinds := make([]string, 0, len(events))
			for _, event := range events {
				kinds = append(kinds, event.Kind)
			}
			if len(kinds) != len(test.want) {
				t.Fatalf("events = %v, want %v", kinds, test.want)
			}
			for i, want := range test.want {
				if kinds[i] != want {
					t.Fatalf("events = %v, want %v", kinds, test.want)
				}
			}

			// Every payload must survive the trip to Postgres JSONB and back.
			for _, event := range events {
				assertEventRoundTrips(t, event)
				assertSummaryText(t, event)
			}

			if test.check != nil {
				test.check(t, events)
			}
		})
	}
}

// changeLabels renders scope changes compactly so table expectations stay
// readable; the values of edited fields are pinned by TestDiffScopesEditFields.
func changeLabels(changes []ScopeChange) []string {
	if len(changes) == 0 {
		return nil
	}
	labels := make([]string, 0, len(changes))
	for _, change := range changes {
		label := string(change.Kind) + " " + change.Item.AssetType + " " + change.Item.Identifier
		for _, field := range change.Fields {
			label += " [" + field.Field + "]"
		}
		labels = append(labels, label)
	}
	return labels
}

// segmentOps lists the op of every segment, for failure messages.
func segmentOps(segments []DiffSegment) []DiffOp {
	ops := make([]DiffOp, 0, len(segments))
	for _, segment := range segments {
		ops = append(ops, segment.Op)
	}
	return ops
}

// segmentWords returns the words carried by the segments whose op is listed.
func segmentWords(segments []DiffSegment, ops ...DiffOp) []string {
	var words []string
	for _, segment := range segments {
		for _, op := range ops {
			if segment.Op == op {
				words = append(words, strings.Fields(segment.Text)...)
				break
			}
		}
	}
	return words
}

// assertDiffReconstructs checks the central invariant of a word diff: equal and
// delete segments spell the previous text, equal and insert segments spell the
// next text, and the reported counts are exactly the words in those segments.
func assertDiffReconstructs(t *testing.T, previous, next string, diff TextDiff) {
	t.Helper()

	removedWords := segmentWords(diff.Segments, DiffDelete)
	addedWords := segmentWords(diff.Segments, DiffInsert)
	if diff.Added != len(addedWords) {
		t.Fatalf("added = %d, but insert segments hold %d words", diff.Added, len(addedWords))
	}
	if diff.Removed != len(removedWords) {
		t.Fatalf("removed = %d, but delete segments hold %d words", diff.Removed, len(removedWords))
	}
	if want := diff.Added > 0 || diff.Removed > 0; diff.Changed != want {
		t.Fatalf("changed = %v, want %v", diff.Changed, want)
	}
	if diff.Changed != (len(addedWords) > 0 || len(removedWords) > 0) {
		t.Fatalf("changed disagrees with the segment ops")
	}

	gotPrevious := strings.Join(segmentWords(diff.Segments, DiffEqual, DiffDelete), " ")
	if want := strings.Join(strings.Fields(previous), " "); gotPrevious != want {
		t.Fatalf("segments rebuild previous with %d words, want %d",
			len(strings.Fields(gotPrevious)), len(strings.Fields(want)))
	}
	gotNext := strings.Join(segmentWords(diff.Segments, DiffEqual, DiffInsert), " ")
	if want := strings.Join(strings.Fields(next), " "); gotNext != want {
		t.Fatalf("segments rebuild next with %d words, want %d",
			len(strings.Fields(gotNext)), len(strings.Fields(want)))
	}

	// The renderer joins segments with spaces, so each segment must be single
	// space normalised and adjacent segments must not share an op.
	for i, segment := range diff.Segments {
		if normalized := strings.Join(strings.Fields(segment.Text), " "); segment.Text != normalized {
			t.Fatalf("segment %d text %q is not single-space normalised", i, segment.Text)
		}
		if i > 0 && diff.Segments[i-1].Op == segment.Op {
			t.Fatalf("segments %d and %d share op %q, want coalesced runs", i-1, i, segment.Op)
		}
	}
}

// assertEventRoundTrips marshals an event the way the store will and checks it
// comes back with the same identity and payload keys.
func assertEventRoundTrips(t *testing.T, event ChangeEvent) {
	t.Helper()

	if _, err := json.Marshal(event.Payload); err != nil {
		t.Fatalf("payload of %s does not marshal: %v", event.Kind, err)
	}
	raw, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("event %s does not marshal: %v", event.Kind, err)
	}
	var decoded ChangeEvent
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("event %s does not unmarshal: %v", event.Kind, err)
	}
	if decoded.Kind != event.Kind || decoded.Summary != event.Summary {
		t.Fatalf("event changed in round trip: %+v, want %+v", decoded, event)
	}
	if len(decoded.Payload) != len(event.Payload) {
		t.Fatalf("payload of %s lost keys in round trip: %v", event.Kind, decoded.Payload)
	}
}

// assertSummaryText enforces the history UI contract: a plain ASCII line with no
// em dash, so it renders the same in every terminal and font.
func assertSummaryText(t *testing.T, event ChangeEvent) {
	t.Helper()

	if event.Summary == "" {
		t.Fatalf("event %s has an empty summary", event.Kind)
	}
	if strings.ContainsRune(event.Summary, '\u2014') {
		t.Fatalf("summary %q of %s contains an em dash", event.Summary, event.Kind)
	}
	for _, r := range event.Summary {
		if r > unicode.MaxASCII {
			t.Fatalf("summary %q of %s is not plain ASCII", event.Summary, event.Kind)
		}
	}
}
