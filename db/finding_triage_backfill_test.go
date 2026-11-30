package db

import (
	"reflect"
	"testing"
)

// The legacy reason shape glued the checklist onto the verdict prose; the backfill must split
// it out exactly, because that text was the only record of what the triager wanted next.
func TestParseMissingEvidenceLegacyShape(t *testing.T) {
	reason := "Not an auth bypass / no demonstrated impact.\n\nMissing evidence:\n- proof traffic bound\n- a negative control"
	got := ParseMissingEvidence(reason)
	want := []string{"proof traffic bound", "a negative control"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsed = %#v, want %#v", got, want)
	}
	if ParseMissingEvidence("plain verdict with no checklist") != nil {
		t.Fatal("a reason without the marker must yield no checklist")
	}
	empty := ParseMissingEvidence("verdict\n\nMissing evidence:\n")
	if len(empty) != 0 {
		t.Fatalf("empty checklist parsed to %#v", empty)
	}
}
