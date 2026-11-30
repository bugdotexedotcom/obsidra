package db

import (
	"fmt"
	"testing"
	"time"

	"obsidra/programs"
)

// A program at the platform's record cap used to fail every sync with "stack depth
// limit exceeded" because removals were expressed as one giant NOT IN list. The commit
// path works on id arrays, so the size of a listing no longer matters.
func TestCommitProgramPollHandlesPlatformMaximumListings(t *testing.T) {
	f := newCommitFixture(t)

	const total = 9900
	items := make([]programs.ScopeItem, 0, total)
	for i := 0; i < total; i++ {
		items = append(items, programs.ScopeItem{AssetType: "URL", Identifier: fmt.Sprintf("host-%04d.example.com", i)})
	}
	now := time.Now()
	f.sync(items, programs.SyncOptions{Now: now.Add(-2 * time.Hour), Baseline: true, Complete: true})

	keep := items[:10]
	f.sync(keep, programs.SyncOptions{Now: now.Add(-time.Hour), Complete: true}) // first miss
	f.sync(keep, programs.SyncOptions{Now: now, Complete: true})                 // second miss: removed

	active, err := f.d.ListProgramScope(f.id, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 10 {
		t.Fatalf("active scope = %d, want 10", len(active))
	}
	if got := len(f.logChanges()); got != total-10 {
		t.Fatalf("scope log has %d removals, want %d", got, total-10)
	}
}
