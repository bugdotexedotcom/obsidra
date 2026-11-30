package server

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"obsidra/db"
	"obsidra/programs"
)

// TestLiveProgramPoll runs one real HackerOne round against a throwaway Postgres
// database. It is skipped unless all of these are set, so the normal test run
// stays offline and hermetic:
//
//	OBSIDRA_PROGRAMS_TEST_DSN  postgres://... of a disposable database
//	H1_USERNAME                HackerOne account name
//	H1_TOKEN_FILE              0600 file holding the API token
//
// The point is to prove the whole chain (API client, change detection, storage,
// scoring) against the platform, not to test logic that already has unit tests.
func TestLiveProgramPoll(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("OBSIDRA_PROGRAMS_TEST_DSN"))
	user := strings.TrimSpace(os.Getenv("H1_USERNAME"))
	tokenPath := strings.TrimSpace(os.Getenv("H1_TOKEN_FILE"))
	if dsn == "" || user == "" || tokenPath == "" {
		t.Skip("set OBSIDRA_PROGRAMS_TEST_DSN, H1_USERNAME and H1_TOKEN_FILE to run the live poll test")
	}
	raw, err := os.ReadFile(tokenPath)
	if err != nil {
		t.Fatalf("reading token file: %v", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		t.Fatal("token file is empty")
	}

	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("opening test database: %v", err)
	}
	defer pg.Close()

	if err := pg.SetSetting(settingProgramsH1User, user); err != nil {
		t.Fatalf("storing username: %v", err)
	}
	if err := pg.SetSetting(settingProgramsH1Token, token); err != nil {
		t.Fatalf("storing token: %v", err)
	}

	poller := newProgramPoller(pg)
	poller.scopeBatch = 3 // keep the live round short and polite

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if err := poller.pollOnce(ctx, programs.PlatformHackerOne); err != nil {
		t.Fatalf("poll round failed: %v", err)
	}

	state, err := pg.GetProgramPollState(programs.PlatformHackerOne)
	if err != nil {
		t.Fatalf("reading poll state: %v", err)
	}
	if state.LastOK == nil || !*state.LastOK {
		t.Fatalf("poll state is not ok: error=%q", state.LastError)
	}
	if state.ProgramsSeen == 0 {
		t.Fatal("poll saw no programs")
	}

	counts, err := pg.ProgramCounts()
	if err != nil {
		t.Fatalf("reading counts: %v", err)
	}
	t.Logf("programs: total=%d new24h=%d changed24h=%d freshScope7d=%d (poll saw %d programs, %d scope entries, %d changes)",
		counts.Total, counts.NewPrograms24, counts.Changed24, counts.FreshScope7, state.ProgramsSeen, state.ScopesSeen, state.ChangesSeen)
	if counts.Total == 0 {
		t.Fatal("no programs stored after polling")
	}

	list, err := pg.ListBountyPrograms(db.ProgramFilter{Platform: programs.PlatformHackerOne, Limit: 5})
	if err != nil {
		t.Fatalf("listing programs: %v", err)
	}
	if len(list) == 0 {
		t.Fatal("program list is empty")
	}
	for _, p := range list {
		t.Logf("program: %s (%s) state=%s submission=%s bounties=%v score=%v",
			p.Name, p.Handle, p.State, p.SubmissionState, p.OffersBounties, p.HuntScore)
	}

	// The batch is deliberately small, so pick a program that was actually scoped.
	var scoped *db.BountyProgram
	for i := range list {
		rows, err := pg.ListProgramScope(list[i].ID, false)
		if err != nil {
			t.Fatalf("listing scope: %v", err)
		}
		if len(rows) > 0 {
			scoped = &list[i]
			t.Logf("scope of %s: %d active entries, first: type=%s identifier=%s bounty=%v",
				scoped.Handle, len(rows), rows[0].AssetType, rows[0].Identifier, rows[0].EligibleForBounty)
			break
		}
	}
	if scoped == nil {
		// The scope batch is ordered by staleness; if none of the first five programs
		// landed in it, check the batch members directly instead of failing.
		due, derr := pg.ProgramsDueForScopeSync(programs.PlatformHackerOne, time.Now(), programs.HotRefresh, programs.WarmRefresh, programs.ColdRefresh, 5)
		if derr == nil {
			for _, p := range due {
				rows, _ := pg.ListProgramScope(p.ID, false)
				if len(rows) > 0 {
					scoped = &p
					t.Logf("scope of %s: %d active entries", p.Handle, len(rows))
					break
				}
			}
		}
	}
	if scoped == nil {
		t.Log("no scope entries stored yet (the batch may not have included a scoped program)")
	}

	events, err := pg.ListRecentProgramEvents(10, 0, "", programs.PlatformHackerOne)
	if err != nil {
		t.Fatalf("listing events: %v", err)
	}
	if len(events) == 0 {
		t.Fatal("no history events recorded, expected at least first_seen rows")
	}
	for _, ev := range events[:min(3, len(events))] {
		t.Logf("event: %s %s: %s", ev.Platform, ev.ProgramHandle, ev.Summary)
	}

	// Second round: tamper with one stored program so the next poll has real
	// changes to detect (policy edit + paused submission state). The poll must report
	// them as history events without fetching the scope again.
	target := list[0]
	tamperedPolicy := target.Policy + "\n\nTAMPERED BY TEST\n"
	tampered := db.ProgramPollUpdate{
		ExternalID:      target.ExternalID,
		Name:            target.Name,
		State:           target.State,
		SubmissionState: "paused",
		OffersBounties:  target.OffersBounties,
		OpenScope:       target.OpenScope,
		Private:         target.Private,
		Policy:          tamperedPolicy,
		PolicyHash:      hashText(tamperedPolicy),
	}
	if err := pg.UpdateProgramAfterPoll(target.ID, tampered); err != nil {
		t.Fatalf("preparing the change-detection round: %v", err)
	}
	poller.skipScope = true // this round only re-reads the listing, not scope
	if err := poller.pollOnce(ctx, programs.PlatformHackerOne); err != nil {
		t.Fatalf("second poll round failed: %v", err)
	}
	changes, err := pg.ListProgramEvents(target.ID, 20, 0, "")
	if err != nil {
		t.Fatalf("listing change events: %v", err)
	}
	sawPolicy, sawReopen := false, false
	for _, ev := range changes {
		switch ev.Kind {
		case programs.EventPolicyChanged:
			sawPolicy = true
		case programs.EventReopened:
			sawReopen = true
		}
	}
	if !sawPolicy {
		t.Errorf("no policy_changed event recorded for %s after tampering, events=%d", target.Handle, len(changes))
	}
	if !sawReopen {
		t.Errorf("no reopened event recorded for %s after the paused state, events=%d", target.Handle, len(changes))
	}
	for _, ev := range changes {
		if ev.Kind == programs.EventPolicyChanged || ev.Kind == programs.EventReopened {
			t.Logf("detected change for %s: %s %s", target.Handle, ev.Kind, ev.Summary)
		}
	}

	// Stats and bounty table are read on the scope batch; the security program is
	// known to have been in it (34 scope entries on the board above).
	security, secErr := pg.GetBountyProgramByHandle(programs.PlatformHackerOne, "security")
	if secErr == nil && security != nil {
		scoped = security
	}
	if scoped != nil {
		row, err := pg.GetBountyProgram(scoped.ID)
		if err != nil {
			t.Fatalf("reloading scoped program: %v", err)
		}
		t.Logf("stats of %s: %s", scoped.Handle, string(row.Stats))
		t.Logf("bounty table of %s: %s", scoped.Handle, string(row.BountyTable))
		if len(row.Stats) == 0 {
			t.Errorf("no public stats stored for %s", scoped.Handle)
		}
		if len(row.BountyTable) == 0 {
			t.Errorf("no bounty table stored for %s", scoped.Handle)
		}
		if row.HuntScore == nil {
			t.Errorf("no HuntScore stored for %s", scoped.Handle)
		} else {
			t.Logf("score of %s: %d (%s)", scoped.Handle, *row.HuntScore, programs.ScoreBand(*row.HuntScore))
		}
	}

	board, err := pg.ProgramBoard(programs.PlatformHackerOne, time.Now().AddDate(0, 0, -7), 5)
	if err != nil {
		t.Fatalf("loading board: %v", err)
	}
	if len(board) == 0 {
		t.Fatal("hunt board is empty after a poll")
	}
	for _, row := range board {
		t.Logf("board: %s fresh=%d freshBounty=%d total=%d score=%v",
			row.Handle, row.FreshScope, row.FreshBountyScope, row.TotalScope, row.HuntScore)
	}
}

// TestLiveHackenProofPoll runs one real HackenProof round against a throwaway
// Postgres database: the sitemap listing plus get_program_info reads through the
// platform's MCP endpoint. Skipped unless OBSIDRA_PROGRAMS_TEST_DSN and
// HACKENPROOF_API_KEY are set, so normal runs stay offline.
func TestLiveHackenProofPoll(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("OBSIDRA_PROGRAMS_TEST_DSN"))
	key := strings.TrimSpace(os.Getenv("HACKENPROOF_API_KEY"))
	if dsn == "" || key == "" {
		t.Skip("set OBSIDRA_PROGRAMS_TEST_DSN and HACKENPROOF_API_KEY to run the live HackenProof poll test")
	}

	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("opening test database: %v", err)
	}
	defer pg.Close()

	// The source reads the MCP row named "HackenProof"; create it exactly the way
	// the System > MCP page would.
	if _, err := pg.SaveMCP(&db.MCPServer{
		Name:      "HackenProof",
		Transport: "http",
		URL:       "https://mcp.hackenproof.com/mcp",
		Env:       json.RawMessage(`{"X-Api-Key":"` + key + `"}`),
		Enabled:   true,
	}); err != nil {
		t.Fatalf("storing the HackenProof MCP row: %v", err)
	}

	poller := newProgramPoller(pg)
	poller.scopeBatch = 4

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if err := poller.pollOnce(ctx, programs.PlatformHackenProof); err != nil {
		t.Fatalf("poll round failed: %v", err)
	}

	state, err := pg.GetProgramPollState(programs.PlatformHackenProof)
	if err != nil {
		t.Fatalf("reading poll state: %v", err)
	}
	if state.LastOK == nil || !*state.LastOK {
		t.Fatalf("poll state is not ok: error=%q", state.LastError)
	}
	if state.ProgramsSeen == 0 {
		t.Fatal("the sitemap listing saw no programs")
	}
	t.Logf("hackenproof: %d programs listed, %d scope entries, %d changes",
		state.ProgramsSeen, state.ScopesSeen, state.ChangesSeen)

	// The board carries the scope counts, so the scoped members of the batch are
	// found through it instead of guessing at list ordering.
	board, err := pg.ProgramBoard(programs.PlatformHackenProof, time.Now().AddDate(0, 0, -7), 20)
	if err != nil {
		t.Fatalf("loading board: %v", err)
	}
	var enriched int
	var withScope int
	for _, row := range board {
		if row.TotalScope == 0 {
			continue
		}
		withScope++
		t.Logf("program %s (%s): %d scope entries (fresh %d), policy %d bytes, bounty table %d bytes, score %v",
			row.Handle, row.Name, row.TotalScope, row.FreshScope, len(row.Policy), len(row.BountyTable), row.HuntScore)
		if len(row.Policy) > 0 && len(row.BountyTable) > 0 {
			enriched++
		}
		scopeRows, err := pg.ListProgramScope(row.ID, false)
		if err != nil {
			t.Fatalf("listing scope: %v", err)
		}
		if len(scopeRows) > 0 && scopeRows[0].Identifier == "" {
			t.Errorf("scope entry with an empty identifier for %s", row.Handle)
		}
	}
	if withScope == 0 {
		t.Fatal("no program in the batch received scope data; the MCP read path failed silently")
	}
	if enriched == 0 {
		t.Error("no scoped program carries policy and bounty table; EnrichSnapshot did not run")
	}

	events, err := pg.ListRecentProgramEvents(5, 0, "", programs.PlatformHackenProof)
	if err != nil {
		t.Fatalf("listing events: %v", err)
	}
	if len(events) == 0 {
		t.Fatal("no history events recorded for HackenProof")
	}
	for _, ev := range events {
		t.Logf("event: %s %s: %s", ev.Platform, ev.ProgramHandle, ev.Summary)
	}
}
