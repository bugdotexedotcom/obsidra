package programs

import "testing"

// Learning a state for the first time is not a change. Without this guard every
// program whose state is discovered as paused would claim "Submissions paused"
// even though nothing happened.
func TestDetectChangesDoesNotReportPauseFromUnknownState(t *testing.T) {
	prev := PreviousState{Snapshot: &Snapshot{Handle: "unknown-before", SubmissionState: ""}}
	events := DetectChanges(prev, Snapshot{Handle: "unknown-before", SubmissionState: "paused"})
	for _, ev := range events {
		if ev.Kind == EventPaused {
			t.Fatalf("unknown -> paused must not report a pause event: %+v", ev)
		}
	}

	known := PreviousState{Snapshot: &Snapshot{Handle: "open-before", SubmissionState: "open"}}
	var paused bool
	for _, ev := range DetectChanges(known, Snapshot{Handle: "open-before", SubmissionState: "paused"}) {
		if ev.Kind == EventPaused {
			paused = true
		}
	}
	if !paused {
		t.Fatal("open -> paused must report a pause event")
	}
}
