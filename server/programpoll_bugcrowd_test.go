package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"obsidra/db"
	"obsidra/programs"
)

// bugcrowdDetailSource is a source whose scope read also returns a document
// detail, the way the real Bugcrowd client does.
type bugcrowdDetailSource struct {
	scriptedSource
	detail programs.ScopeDetail
	err    error
}

func (s *bugcrowdDetailSource) FetchScopesWithDetail(context.Context, string) ([]programs.ScopeItem, programs.ScopeDetail, error) {
	if s.err != nil {
		return nil, programs.ScopeDetail{}, s.err
	}
	return s.scopes, s.detail, nil
}

// bugcrowdListingSource lists fixed snapshots and serves scopes from the embed.
type bugcrowdListingSource struct {
	bugcrowdDetailSource
	snaps []programs.Snapshot
}

func (s *bugcrowdListingSource) ListPrograms(context.Context) ([]programs.Snapshot, error) {
	return s.snaps, nil
}

func bountyTableJSON(t *testing.T) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(programs.BountyTable{
		Currency: "USD", UseRange: true,
		Rows: []programs.BountyRow{{Severity: "P1", Range: true, Min: 3800, Max: 8000}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func hasEventKind(events []db.ProgramEventInput, kind string) bool {
	for _, e := range events {
		if e.Kind == kind {
			return true
		}
	}
	return false
}

// A document that reports no rewards is a real read: the stored table must change.
func TestPlanRecordsBountyChangeWhenDocumentReadsEmptyTable(t *testing.T) {
	prev := existingProgram(programs.PlatformBugcrowd)
	prev.BountyTable = bountyTableJSON(t)
	snap := openSnap(programs.PlatformBugcrowd) // empty table from the listing
	tableFetched := planProgramPoll(pollInput{
		Snap: snap, Round: programRound{ID: 7, Prev: prev}, FetchScope: true,
		ScopeComplete: true, TableFetched: true, Now: planNow,
	})
	if !hasEventKind(newsEvents(tableFetched.Commit), programs.EventBountyChanged) {
		t.Fatal("an empty table after a real document read must record a bounty change")
	}
	notFetched := planProgramPoll(pollInput{
		Snap: snap, Round: programRound{ID: 7, Prev: prev}, FetchScope: true,
		ScopeComplete: true, Now: planNow,
	})
	if hasEventKind(newsEvents(notFetched.Commit), programs.EventBountyChanged) {
		t.Fatal("a round that did not read the table must not record a bounty change")
	}
}

func TestApplyProgramLeavesBountyTableWhenNotFetched(t *testing.T) {
	f := newPollFixture(t, programs.PlatformBugcrowd, false)
	table := bountyTableJSON(t)
	if _, err := f.d.Exec(`UPDATE bounty_programs SET bounty_table = $2, scopes_synced_at = now() WHERE id = $1`, f.id, table); err != nil {
		t.Fatal(err)
	}
	src := &bugcrowdDetailSource{
		scriptedSource: scriptedSource{scopes: asScope("a.example.com")},
		detail:         programs.ScopeDetail{BountyFetched: false},
	}
	f.round(src, programs.Snapshot{State: "open", SubmissionState: "open"}, true)
	got, err := f.d.GetBountyProgram(f.id)
	if err != nil {
		t.Fatal(err)
	}
	var stored programs.BountyTable
	if err := json.Unmarshal(got.BountyTable, &stored); err != nil {
		t.Fatalf("stored table is not JSON: %v (%s)", err, got.BountyTable)
	}
	if len(stored.Rows) != 1 || stored.Rows[0].Severity != "P1" {
		t.Fatalf("a round that did not read the table lost it: %+v", stored)
	}
}

func TestApplyProgramUsesScopeDetail(t *testing.T) {
	f := newPollFixture(t, programs.PlatformBugcrowd, false)
	started := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	open := true
	src := &bugcrowdDetailSource{
		scriptedSource: scriptedSource{scopes: asScope("a.example.com")},
		detail: programs.ScopeDetail{
			SubmissionState:    "paused",
			OpenScope:          &open,
			Policy:             "new policy",
			StartedAcceptingAt: &started,
			BountyFetched:      true,
			BountyTable: programs.BountyTable{Currency: "USD", UseRange: true,
				Rows: []programs.BountyRow{{Severity: "P1", Range: true, Min: 3800, Max: 8000}}},
		},
	}
	f.round(src, programs.Snapshot{State: "open"}, true)
	got, err := f.d.GetBountyProgram(f.id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Policy != "new policy" || got.SubmissionState != "paused" || !got.OpenScope {
		t.Fatalf("stored program = policy %q, state %q, open scope %v", got.Policy, got.SubmissionState, got.OpenScope)
	}
	if got.StartedAcceptingAt == nil || !got.StartedAcceptingAt.Equal(started) {
		t.Fatalf("started accepting = %v, want %v", got.StartedAcceptingAt, started)
	}
	var table programs.BountyTable
	if err := json.Unmarshal(got.BountyTable, &table); err != nil || len(table.Rows) != 1 {
		t.Fatalf("bounty table = %s, err %v", got.BountyTable, err)
	}
}

func TestApplyProgramSetsAndClearsScopeBackoff(t *testing.T) {
	f := newPollFixture(t, programs.PlatformBugcrowd, false)
	src := &bugcrowdDetailSource{err: programs.ErrScopeUnavailable}
	prev, err := f.d.GetBountyProgram(f.id)
	if err != nil {
		t.Fatal(err)
	}
	runErr := f.poller.applyProgram(context.Background(), src,
		programs.Snapshot{Platform: programs.PlatformBugcrowd, Handle: f.handle, State: "open"},
		programRound{ID: f.id, Prev: prev, Baseline: prev.Baseline}, true, &f.st)
	if !errors.Is(runErr, programs.ErrScopeUnavailable) {
		t.Fatalf("applyProgram = %v, want ErrScopeUnavailable", runErr)
	}
	var until *time.Time
	if err := f.d.QueryRow(`SELECT scope_error_until FROM bounty_programs WHERE id = $1`, f.id).Scan(&until); err != nil {
		t.Fatal(err)
	}
	if until == nil || until.Before(time.Now()) {
		t.Fatalf("scope_error_until = %v, want a future backoff", until)
	}

	src.err = nil
	src.scopes = asScope("a.example.com")
	src.detail = programs.ScopeDetail{BountyFetched: true}
	prev, err = f.d.GetBountyProgram(f.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.poller.applyProgram(context.Background(), src,
		programs.Snapshot{Platform: programs.PlatformBugcrowd, Handle: f.handle, State: "open"},
		programRound{ID: f.id, Prev: prev, Baseline: prev.Baseline}, true, &f.st); err != nil {
		t.Fatalf("applyProgram after recovery: %v", err)
	}
	if err := f.d.QueryRow(`SELECT scope_error_until FROM bounty_programs WHERE id = $1`, f.id).Scan(&until); err != nil {
		t.Fatal(err)
	}
	if until != nil {
		t.Fatalf("scope_error_until = %v after a successful read, want NULL", until)
	}
}

func TestPollPlatformSkipsInvitedScopeRead(t *testing.T) {
	f := newPollFixture(t, programs.PlatformBugcrowd, false)
	handle := "invited-" + f.handle
	t.Cleanup(func() {
		_, _ = f.d.Exec(`DELETE FROM bounty_programs WHERE platform = 'bugcrowd' AND handle = $1`, handle)
	})
	src := &bugcrowdListingSource{
		bugcrowdDetailSource: bugcrowdDetailSource{scriptedSource: scriptedSource{scopes: asScope("a.example.com")}},
		snaps: []programs.Snapshot{{
			Platform: programs.PlatformBugcrowd, Handle: handle, Name: "Invited",
			State: "open", Private: true, Invited: true,
		}},
	}
	var st db.ProgramPollState
	if err := f.poller.pollPlatform(context.Background(), src, programs.PlatformBugcrowd, &st); err != nil {
		t.Fatalf("pollPlatform: %v", err)
	}
	if st.ScopesSeen != 0 {
		t.Fatalf("scopes read = %d, an invited program must not be scope-read", st.ScopesSeen)
	}
	got, err := f.d.GetBountyProgramByHandle(programs.PlatformBugcrowd, handle)
	if err != nil || got == nil {
		t.Fatalf("invited program not stored: (%v, %v)", got, err)
	}
	if !got.Invited || !got.Private {
		t.Fatalf("stored invited program = %+v", got)
	}
}

// bugcrowdSourceModes runs the poller's source builder against settings the test
// writes, then removes them.
func TestBugcrowdSourceModes(t *testing.T) {
	f := newPollFixture(t, programs.PlatformBugcrowd, false)
	clear := func() {
		for _, key := range []string{
			settingProgramsBugcrowdAPIToken, settingProgramsBugcrowdSession, settingProgramsBugcrowdLabel, settingProgramsBugcrowdPublicOnly,
		} {
			if err := f.d.SetSetting(key, ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	clear()
	t.Cleanup(clear)

	if _, _, ok, err := f.poller.source(context.Background(), programs.PlatformBugcrowd); err != nil || ok {
		t.Fatalf("unconfigured source = (ok %v, err %v), want not configured", ok, err)
	}

	if err := f.d.SetSetting(settingProgramsBugcrowdAPIToken, "Token id:secret"); err != nil {
		t.Fatal(err)
	}
	src, hint, ok, err := f.poller.source(context.Background(), programs.PlatformBugcrowd)
	if err != nil || !ok {
		t.Fatalf("api source = (ok %v, err %v)", ok, err)
	}
	apiClient, isClient := src.(*programs.BugcrowdClient)
	if !isClient || apiClient.APIToken != "Token id:secret" {
		t.Fatalf("source = %T %+v, want an API-token client", src, src)
	}
	if hint != "Hacker API token" {
		t.Fatalf("hint = %q, want Hacker API token", hint)
	}

	clear()
	if err := f.d.SetSetting(settingProgramsBugcrowdSession, "cookie-value"); err != nil {
		t.Fatal(err)
	}
	if err := f.d.SetSetting(settingProgramsBugcrowdLabel, "hunter@example.test"); err != nil {
		t.Fatal(err)
	}
	src, hint, ok, err = f.poller.source(context.Background(), programs.PlatformBugcrowd)
	if err != nil || !ok {
		t.Fatalf("session source = (ok %v, err %v)", ok, err)
	}
	c, isClient := src.(*programs.BugcrowdClient)
	if !isClient || c.Session != "cookie-value" {
		t.Fatalf("source = %T %+v, want a session client", src, src)
	}
	if hint != "hunter@example.test" {
		t.Fatalf("hint = %q, want the label", hint)
	}

	clear()
	if err := f.d.SetSetting(settingProgramsBugcrowdPublicOnly, "1"); err != nil {
		t.Fatal(err)
	}
	src, hint, ok, err = f.poller.source(context.Background(), programs.PlatformBugcrowd)
	if err != nil || !ok {
		t.Fatalf("public-only source = (ok %v, err %v)", ok, err)
	}
	c, isClient = src.(*programs.BugcrowdClient)
	if !isClient || c.Session != "" {
		t.Fatalf("public-only source = %T %+v, want a client without a session", src, src)
	}
	if hint != "public programs" {
		t.Fatalf("hint = %q, want public programs", hint)
	}
}

func TestBugcrowdScopeLimits(t *testing.T) {
	p := &ProgramPoller{scopeBatch: 7}
	if batch, budget := p.scopeLimits(programs.PlatformBugcrowd); batch != bugcrowdScopeBatchPerPoll || budget != bugcrowdRoundScopeBudget {
		t.Fatalf("bugcrowd limits = (%d, %v), want (%d, %v)", batch, budget, bugcrowdScopeBatchPerPoll, bugcrowdRoundScopeBudget)
	}
	// HackerOne no longer follows the shared sizing: its ~600 requests/hour budget caps
	// the batch, and its round must finish inside the 10-minute cadence.
	if batch, budget := p.scopeLimits(programs.PlatformHackerOne); batch != hackerOneScopeBatchPerPoll || budget != hackerOneRoundScopeBudget {
		t.Fatalf("hackerone limits = (%d, %v), want (%d, %v)", batch, budget, hackerOneScopeBatchPerPoll, hackerOneRoundScopeBudget)
	}
	p.scopeBatch = 0
	if batch, _ := p.scopeLimits(programs.PlatformHackerOne); batch != hackerOneScopeBatchPerPoll {
		t.Fatalf("hackerone default batch = %d, want %d", batch, hackerOneScopeBatchPerPoll)
	}
	if batch, budget := p.scopeLimits(programs.PlatformHackenProof); batch != programScopeBatchPerPoll || budget != programRoundScopeBudget {
		t.Fatalf("hackenproof limits = (%d, %v), want the shared sizing", batch, budget)
	}
}

func TestRecordCredentialExpiry(t *testing.T) {
	at := time.Now().Add(14 * 24 * time.Hour).UTC().Truncate(time.Second)
	rep := &expirySource{at: at, ok: true}
	var st db.ProgramPollState
	recordCredentialExpiry(&st, rep)
	if st.CredentialExpiresAt == nil || !st.CredentialExpiresAt.Equal(at) {
		t.Fatalf("expiry = %v, want %v", st.CredentialExpiresAt, at)
	}
	var plain db.ProgramPollState
	recordCredentialExpiry(&plain, &scriptedSource{})
	if plain.CredentialExpiresAt != nil {
		t.Fatalf("a source without an expiry reporter set %v", plain.CredentialExpiresAt)
	}
}

type expirySource struct {
	at time.Time
	ok bool
}

func (s *expirySource) ListPrograms(context.Context) ([]programs.Snapshot, error) { return nil, nil }
func (s *expirySource) FetchScopes(context.Context, string) ([]programs.ScopeItem, error) {
	return nil, nil
}
func (s *expirySource) FetchProgramStats(context.Context, string) (*programs.ProgramStats, programs.BountyTable, error) {
	return nil, programs.BountyTable{}, nil
}
func (s *expirySource) CredentialExpiry() (time.Time, bool) { return s.at, s.ok }

// The spec parks a WAF-blocked platform for an hour and a dead session for ten
// minutes; without this, a dead cookie is retried every tick.
func TestRetryDelayForBugcrowdErrors(t *testing.T) {
	if d, ok := retryDelayForError(fmt.Errorf("listing: %w", programs.ErrBugcrowdBlocked)); !ok || d != time.Hour {
		t.Fatalf("blocked delay = (%v, %v), want (1h, true)", d, ok)
	}
	if d, ok := retryDelayForError(fmt.Errorf("scope: %w", programs.ErrBugcrowdSessionExpired)); !ok || d != 10*time.Minute {
		t.Fatalf("session delay = (%v, %v), want (10m, true)", d, ok)
	}
	if d, ok := retryDelayForError(fmt.Errorf("listing: %w", programs.ErrBugcrowdAPIAuth)); !ok || d != 10*time.Minute {
		t.Fatalf("api auth delay = (%v, %v), want (10m, true)", d, ok)
	}
	if d, ok := retryDelayForError(fmt.Errorf("listing: %w", programs.ErrBugcrowdAPIRateLimited)); !ok || d != 5*time.Minute {
		t.Fatalf("api rate-limit delay = (%v, %v), want (5m, true)", d, ok)
	}
	if _, ok := retryDelayForError(errors.New("something else")); ok {
		t.Fatal("an unrelated error must not be parked")
	}
	if _, ok := retryDelayForError(nil); ok {
		t.Fatal("nil must not be parked")
	}
}

// A Bugcrowd document that legitimately has no rewards is a fetched answer, so the
// daily stats call must not repeat on every scope refresh. HackerOne keeps the
// "empty table means unknown" retry because its stats call is what fills the table.
func TestStatsDuePlatformRules(t *testing.T) {
	recent := planNow.Add(-time.Hour)
	emptyButRecent := &db.BountyProgram{StatsCapturedAt: &recent}
	if statsDue(programs.PlatformBugcrowd, emptyButRecent, planNow) {
		t.Fatal("bugcrowd: a recently fetched empty table must not be due again")
	}
	if !statsDue(programs.PlatformHackerOne, emptyButRecent, planNow) {
		t.Fatal("hackerone: the existing empty-table retry must be unchanged")
	}
	old := planNow.Add(-25 * time.Hour)
	stale := &db.BountyProgram{StatsCapturedAt: &old}
	if !statsDue(programs.PlatformBugcrowd, stale, planNow) {
		t.Fatal("bugcrowd: a stale stats read must be due")
	}
}

// Spec §6.11: the startup line names the mode, including "unconfigured", even
// though the normal Programs page shows it as an error.
func TestBugcrowdUnconfiguredRoundLogsMode(t *testing.T) {
	f := newPollFixture(t, programs.PlatformBugcrowd, false)
	for _, key := range []string{
		settingProgramsBugcrowdAPIToken, settingProgramsBugcrowdSession, settingProgramsBugcrowdLabel, settingProgramsBugcrowdPublicOnly,
	} {
		if err := f.d.SetSetting(key, ""); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	if err := f.poller.pollOnce(context.Background(), programs.PlatformBugcrowd); err != nil {
		t.Fatalf("pollOnce: %v", err)
	}
	if !strings.Contains(buf.String(), "not configured") {
		t.Fatalf("no unconfigured mode log; got log output %q", buf.String())
	}
}
