package server

import (
	"fmt"
	"os"
	"testing"
	"time"

	"obsidra/db"
	"obsidra/programs"
)

// TestPlatformChangeDateIsRecorded: a program the platform dates (its own version date or
// the newest per-asset update) must carry that as last_change_at, so the board does not show
// "no change recorded" beside assets it just reported as added days ago.
func TestPlatformChangeDateIsRecorded(t *testing.T) {
	dsn := os.Getenv("OBSIDRA_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated OBSIDRA_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	// Unique handle + cleanup: the fixture used to reuse "chg-demo", so a second run against
	// the same test database found last_change_at already moved to that run's now() by the
	// third step below - older platform dates then lost the max() comparison and the test
	// failed with "want the platform's date". That was the flake.
	handle := fmt.Sprintf("chg-demo-%d", time.Now().UnixNano())
	id, _, err := pg.UpsertBountyProgram(&db.BountyProgram{Platform: "bugcrowd", Handle: handle, Name: "Chg"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM bounty_programs WHERE id = $1`, id) })
	when := time.Date(2026, 11, 19, 23, 12, 2, 0, time.UTC)
	if err := pg.UpdateProgramAfterPoll(id, db.ProgramPollUpdate{
		ExternalID: "x", Name: "Chg", State: "open", SubmissionState: "open",
		PolicyHash: "h", PlatformChangedAt: &when,
	}); err != nil {
		t.Fatal(err)
	}
	got, err := pg.GetBountyProgram(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastChangeAt == nil || !got.LastChangeAt.Equal(when) {
		t.Fatalf("last_change_at = %v, want the platform's date", got.LastChangeAt)
	}
	// A local observation must NOT override the platform's own date: re-dating an asset
	// made Changed true and wrote now(), claiming the program changed today when its newest
	// published version is a week old.
	if err := pg.UpdateProgramAfterPoll(id, db.ProgramPollUpdate{
		ExternalID: "x", Name: "Chg", State: "open", SubmissionState: "open",
		PolicyHash: "h", Changed: true, PlatformChangedAt: &when,
	}); err != nil {
		t.Fatal(err)
	}
	got, err = pg.GetBountyProgram(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastChangeAt == nil || !got.LastChangeAt.Equal(when) {
		t.Fatalf("the platform date must win over a local observation, got %v", got.LastChangeAt)
	}
	// With no platform date, an observed change is the only signal and does move it.
	if err := pg.UpdateProgramAfterPoll(id, db.ProgramPollUpdate{
		ExternalID: "x", Name: "Chg", State: "open", SubmissionState: "open",
		PolicyHash: "h", Changed: true,
	}); err != nil {
		t.Fatal(err)
	}
	got, err = pg.GetBountyProgram(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastChangeAt == nil || !got.LastChangeAt.After(when) {
		t.Fatalf("without a platform date an observed change must move last_change_at, got %v", got.LastChangeAt)
	}
	_ = programs.PlatformHackerOne
}
