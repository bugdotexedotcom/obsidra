package server

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"obsidra/programs"
)

// fakeMCP is one MCP session in a test: it records calls, can fail, and records its close.
type fakeMCP struct {
	calls   int
	fail    error
	payload string
	closed  bool
}

func (f *fakeMCP) Call(context.Context, string, any) (string, error) {
	f.calls++
	if f.fail != nil {
		return "", f.fail
	}
	return f.payload, nil
}

func (f *fakeMCP) Close() error { f.closed = true; return nil }

// A dropped MCP session must not fail the rest of the round: reconnect once and retry the
// same call, dropping the dead client so nothing else uses it.
func TestHackenProofMCPReconnectsOnceAfterASessionDrop(t *testing.T) {
	dead := &fakeMCP{fail: errors.New("session not found")}
	fresh := &fakeMCP{payload: `{"program":"acme","scopes":[]}`}
	dials := 0
	src := &hackenProofSource{info: map[string]hackenProofProgramInfo{}, pages: map[string]hackenProofPageProgram{}}
	src.dialMCP = func(context.Context) (hackenProofMCP, error) {
		dials++
		if dials == 1 {
			return dead, nil
		}
		return fresh, nil
	}

	raw, err := src.mcpCall(t.Context(), hackenProofToolProgramInfo, map[string]string{"program": "acme"})
	if err != nil {
		t.Fatalf("mcpCall: %v", err)
	}
	if raw != fresh.payload {
		t.Fatalf("payload = %q, want the fresh session's answer", raw)
	}
	if dials != 2 {
		t.Fatalf("dials = %d, want exactly one reconnect", dials)
	}
	if !dead.closed {
		t.Fatal("the dead session was not closed")
	}
	if dead.calls != 1 || fresh.calls != 1 {
		t.Fatalf("calls dead=%d fresh=%d, want one attempt on each", dead.calls, fresh.calls)
	}
}

// If the reconnect itself fails, the error must name both causes instead of hiding the
// original drop behind a dial failure.
func TestHackenProofMCPReconnectFailureNamesBothCauses(t *testing.T) {
	dead := &fakeMCP{fail: errors.New("session not found")}
	dials := 0
	src := &hackenProofSource{info: map[string]hackenProofProgramInfo{}, pages: map[string]hackenProofPageProgram{}}
	src.dialMCP = func(context.Context) (hackenProofMCP, error) {
		dials++
		if dials == 1 {
			return dead, nil
		}
		return nil, errors.New("mcp endpoint refused")
	}
	_, err := src.mcpCall(t.Context(), hackenProofToolProgramInfo, map[string]string{"program": "acme"})
	if err == nil {
		t.Fatal("want an error when the reconnect cannot dial")
	}
	for _, want := range []string{"session not found", "mcp endpoint refused"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q must mention %q", err.Error(), want)
		}
	}
	if dials != 2 {
		t.Fatalf("dials = %d, want one reconnect attempt", dials)
	}
}

// A successful call must not reconnect: one dial, one call.
func TestHackenProofMCPDoesNotReconnectOnSuccess(t *testing.T) {
	session := &fakeMCP{payload: `{}`}
	dials := 0
	src := &hackenProofSource{info: map[string]hackenProofProgramInfo{}, pages: map[string]hackenProofPageProgram{}}
	src.dialMCP = func(context.Context) (hackenProofMCP, error) {
		dials++
		return session, nil
	}
	if _, err := src.mcpCall(t.Context(), hackenProofToolProgramInfo, nil); err != nil {
		t.Fatalf("mcpCall: %v", err)
	}
	if dials != 1 || session.calls != 1 {
		t.Fatalf("dials=%d calls=%d, want exactly one of each", dials, session.calls)
	}
}

// bugcrowdSessionReplacement is the bugcrowd half of the reconnect decision: a fresh stored
// cookie means retry, the same cookie (or no cookie) means park.
func TestBugcrowdReconnectOnlyWhenTheStoredCookieChanged(t *testing.T) {
	e := newInsightEnv(t)
	p := newProgramPoller(e.pg)
	t.Cleanup(func() {
		_ = e.pg.SetSetting(settingProgramsBugcrowdSession, "")
		_ = e.pg.SetSetting(settingProgramsBugcrowdAPIToken, "")
		_ = e.pg.SetSetting(settingProgramsBugcrowdPublicOnly, "")
	})

	used := programs.NewBugcrowdClient("old-cookie")
	if _, _, replaced := p.bugcrowdSessionReplacement(used); replaced {
		t.Fatal("an unchanged cookie must not trigger a reconnect")
	}

	if err := e.pg.SetSetting(settingProgramsBugcrowdSession, "new-cookie"); err != nil {
		t.Fatal(err)
	}
	source, fresh, replaced := p.bugcrowdSessionReplacement(used)
	if !replaced {
		t.Fatal("a changed cookie must trigger a reconnect")
	}
	if fresh == nil || fresh.Session != "new-cookie" {
		t.Fatalf("fresh client session = %v, want new-cookie", fresh)
	}
	if closer, ok := source.(interface{ Close() }); ok {
		closer.Close()
	}

	// The same cookie again: no reconnect, and the provisional source is released.
	if _, _, replaced := p.bugcrowdSessionReplacement(programs.NewBugcrowdClient("new-cookie")); replaced {
		t.Fatal("equal cookies must not trigger a reconnect")
	}
	// Public-only mode has no session to reconnect with.
	if err := e.pg.SetSetting(settingProgramsBugcrowdSession, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.pg.SetSetting(settingProgramsBugcrowdAPIToken, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.pg.SetSetting(settingProgramsBugcrowdPublicOnly, "1"); err != nil {
		t.Fatal(err)
	}
	if _, _, replaced := p.bugcrowdSessionReplacement(used); replaced {
		t.Fatal("public-only mode must not trigger a session reconnect")
	}
}

// A non-session failure must not be retried as though the cookie were the problem.
func TestBugcrowdReconnectIgnoresOtherFailures(t *testing.T) {
	e := newInsightEnv(t)
	p := newProgramPoller(e.pg)
	used := programs.NewBugcrowdClient("old-cookie")
	other := errors.New("bugcrowd: listing programs: HTTP 500")
	if got := p.reconnectBugcrowd(t.Context(), used, other); !errors.Is(got, other) {
		t.Fatalf("reconnectBugcrowd = %v, want the original error untouched", got)
	}
	if got := p.reconnectBugcrowd(t.Context(), used, nil); got != nil {
		t.Fatalf("a successful round must pass through, got %v", got)
	}
}

// Saving a fresh cookie is the operator's reconnect: the parked schedule must be cleared and a
// poll started immediately, not after the ten-minute session park.
func TestSavingABugcrowdCookieClearsTheExpiredSessionPark(t *testing.T) {
	f := newAPIFixture(t)
	parked := time.Now().Add(9 * time.Minute)
	st, err := f.pg.GetProgramPollState("bugcrowd")
	if err != nil {
		t.Fatal(err)
	}
	st.NextPollAt = &parked
	st.LastError = "bugcrowd: session expired or invalid; save a fresh _bugcrowd_session cookie"
	if err := f.pg.SaveProgramPollState(st); err != nil {
		t.Fatal(err)
	}
	code, body := f.do("PUT", "/api/programs/credentials", `{"platform":"bugcrowd","token":"fresh-cookie"}`)
	if code != 200 {
		t.Fatalf("save credentials = %d (%s)", code, body)
	}
	st, err = f.pg.GetProgramPollState("bugcrowd")
	if err != nil {
		t.Fatal(err)
	}
	if st.NextPollAt == nil || st.NextPollAt.After(time.Now().Add(time.Minute)) {
		t.Fatalf("next poll = %v, want it cleared so the platform reconnects now", st.NextPollAt)
	}
}
