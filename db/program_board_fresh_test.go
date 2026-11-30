package db

import (
	"testing"
	"time"
)

// TestProgramBoardCountsFreshScopeByPlatformDate: the hunt board ranks a program by how
// much scope it added inside the window, and the count must come from the platform's
// own date (added_at), not from when this instance first read the asset. A platform
// whose assets carry dates therefore ranks even on its first poll; one whose assets are
// launch-dated (or undated) ranks nothing, which is the honest reading.
func TestProgramBoardCountsFreshScopeByPlatformDate(t *testing.T) {
	d := costDB(t)
	id, _, err := d.UpsertBountyProgram(&BountyProgram{Platform: "board-test-platform", Handle: "fresh-demo", Name: "Fresh Demo"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	fresh := now.Add(-48 * time.Hour)
	old := now.Add(-90 * 24 * time.Hour)
	for _, row := range []struct {
		ident  string
		at     time.Time
		source string
	}{
		{"new.example.com", fresh, "observed"},
		{"old.example.com", old, "launch"},
	} {
		if _, err := d.Exec(`INSERT INTO program_scope
			(program_id, asset_type, identifier, added_at, added_source, first_seen_at, last_seen_at)
			VALUES ($1,'website',$2,$3,$4,$3,$3)`, id, row.ident, row.at, row.source); err != nil {
			t.Fatal(err)
		}
	}

	board, err := d.ProgramBoard("board-test-platform", now.AddDate(0, 0, -7), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(board) != 1 {
		t.Fatalf("board rows = %d, want 1", len(board))
	}
	if board[0].FreshScope != 1 || board[0].TotalScope != 2 {
		t.Fatalf("fresh=%d total=%d, want 1 fresh of 2", board[0].FreshScope, board[0].TotalScope)
	}

	// A window that starts after the asset was added counts nothing: freshness is the
	// asset's own date, so narrowing the window must drop it.
	board, err = d.ProgramBoard("board-test-platform", now.Add(-time.Hour), 0)
	if err != nil {
		t.Fatal(err)
	}
	if board[0].FreshScope != 0 {
		t.Fatalf("fresh=%d in a window starting an hour ago, want 0", board[0].FreshScope)
	}
	// The 90-day-old asset is still not fresh, whatever window is chosen.
	board, err = d.ProgramBoard("board-test-platform", now.AddDate(0, 0, -60), 0)
	if err != nil {
		t.Fatal(err)
	}
	if board[0].FreshScope != 1 {
		t.Fatalf("fresh=%d in a 60-day window, want only the 48h asset", board[0].FreshScope)
	}
}
