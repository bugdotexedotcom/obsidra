package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"obsidra/agent"
	"obsidra/browser"
	"obsidra/db"
)

func TestParseBrowserHostListNormalizesAndDeduplicates(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want []string
	}{
		{"empty", "", nil},
		{"whitespace only", "  \n\t ", nil},
		{"single", "sso.provider.example", []string{"sso.provider.example"}},
		{"comma separated with spaces", " sso.provider.example , Partner.Example ", []string{"sso.provider.example", "partner.example"}},
		{"newline separated", "sso.provider.example\npartner.example\n", []string{"sso.provider.example", "partner.example"}},
		{"mixed separators", "a.example,b.example\nc.example d.example", []string{"a.example", "b.example", "c.example", "d.example"}},
		{"root dot trimmed", "a.example.", []string{"a.example"}},
		{"case folded", "SSO.Example", []string{"sso.example"}},
		{"deduplicated", "a.example, A.Example., a.example", []string{"a.example"}},
		{"empty segments dropped", ",,a.example,,", []string{"a.example"}},
	}
	for _, testCase := range cases {
		got := parseBrowserHostList(testCase.raw)
		if len(got) != len(testCase.want) {
			t.Fatalf("%s: parsed %v, want %v", testCase.name, got, testCase.want)
		}
		for i := range got {
			if got[i] != testCase.want[i] {
				t.Fatalf("%s: parsed %v, want %v", testCase.name, got, testCase.want)
			}
		}
	}
}

func TestParseBrowserHostListIsACanonicalHostPerEntry(t *testing.T) {
	// The flow-host list is a set-once global of plain hostnames; anything
	// that is not a bare hostname (URLs, ports, schemes) is dropped rather
	// than half-matched, so a mis-declared entry fails closed instead of
	// silently following redirects.
	got := parseBrowserHostList("https://sso.example/login evil.example:8443 ok.example")
	if len(got) != 1 || got[0] != "ok.example" {
		t.Fatalf("parsed %v, want only the bare hostname entry", got)
	}
	if strings.Contains(strings.Join(got, ","), "sso.example") {
		t.Fatal("a URL entry must not be partially accepted")
	}
}

// TestBrowserApprovalFlowWiringAgainstLiveStore exercises the production
// dependency wiring (lease store transitions, the real intercept approval
// queue, the pending-row reader) end to end against the live store, without
// installing any process-global hook.
func TestBrowserApprovalFlowWiringAgainstLiveStore(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	key := []byte("wiring-test-hmac-key-material-0042")
	flow, err := browser.NewApprovalFlow(browserApprovalFlowDeps(d, key))
	if err != nil {
		t.Fatalf("NewApprovalFlow over the wiring deps: %v", err)
	}
	authorize := browserActionAuthorizer(d, flow)

	task, err := d.CreateTask("browser policy wiring verification", "browser policy wiring", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	lease, err := d.BrowserLeases().Acquire(db.BrowserLease{
		TaskID: task.ID, Engine: "playwright-mcp",
		ProfilePath: fmt.Sprintf("/tmp/browser-policy-wiring-%d", task.ID),
		Owner:       "policy-wiring", ProxyPolicy: "none", UAPolicy: "default",
		ArtifactRoot: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// latestPendingID finds the approval row the flow enqueued for one action.
	latestPendingID := func(t *testing.T, action string) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`SELECT id FROM intercept_pending WHERE tool_name=$1 AND status='pending' ORDER BY id DESC LIMIT 1`, action).Scan(&id); err != nil {
			t.Fatalf("no pending approval row for %s: %v", action, err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		return id
	}
	leaseRow := func(t *testing.T) (status, awaiting string) {
		t.Helper()
		if err := d.QueryRow(`SELECT status, awaiting_operation FROM browser_leases WHERE id=$1`, lease.ID).Scan(&status, &awaiting); err != nil {
			t.Fatal(err)
		}
		return status, awaiting
	}

	// A nested call without a lease denies fail-closed before anything is
	// enqueued or any lease row is touched.
	if decision := authorize(context.Background(), "browser_evaluate", json.RawMessage(`{"function":"1+1"}`)); decision.Allowed || decision.Outcome != browser.OutcomeDenied {
		t.Fatalf("lease-less nested call = %+v, want fail-closed denial", decision)
	}

	// Ask: non-blocking, lease → awaiting_approval, a real pending row
	// carrying the tool input for human review.
	metadata := json.RawMessage(fmt.Sprintf(`{"function":"1+1","lease_id":%d}`, lease.ID))
	ask := authorize(context.Background(), "browser_evaluate", metadata)
	if ask.Allowed || ask.Outcome != browser.OutcomeApprovalRequired || ask.OperationID == "" {
		t.Fatalf("ask = %+v, want APPROVAL_REQUIRED with an operation id", ask)
	}
	if status, awaiting := leaseRow(t); status != "awaiting_approval" || awaiting != ask.OperationID {
		t.Fatalf("lease = (%s, %s), want awaiting_approval carrying the operation id", status, awaiting)
	}
	pendingID := latestPendingID(t, "browser_evaluate")
	// tool_input is JSONB, so its text rendering is PostgreSQL-normalized;
	// the assertion decodes the value instead of matching a literal string.
	var toolInput string
	if err := d.QueryRow(`SELECT tool_input::text FROM intercept_pending WHERE id=$1`, pendingID).Scan(&toolInput); err != nil {
		t.Fatal(err)
	}
	var passedThrough struct {
		Function string `json:"function"`
		LeaseID  int64  `json:"lease_id"`
	}
	if err := json.Unmarshal([]byte(toolInput), &passedThrough); err != nil {
		t.Fatalf("pending row tool_input = %s, want JSON: %v", toolInput, err)
	}
	if passedThrough.Function != "1+1" || passedThrough.LeaseID != lease.ID {
		t.Fatalf("pending row tool_input = %s, want the browser tool arguments passed through", toolInput)
	}

	// Approval: the human decides the pending row; the next ask mints the
	// one-use signed token and consumes the approval.
	if resolved, err := d.ResolveIntercept(pendingID, "allowed", "allow", "allowed by wiring test"); err != nil || !resolved {
		t.Fatalf("resolve approval: resolved=%v err=%v", resolved, err)
	}
	allowed := authorize(context.Background(), "browser_evaluate", metadata)
	if !allowed.Allowed || allowed.Outcome != browser.OutcomeAllowed || allowed.Token == "" {
		t.Fatalf("approved call = %+v, want allowed with the one-use signed token", allowed)
	}
	if operation, ok := browser.VerifyInvocationToken(key, allowed.Token, lease.ID, "browser_evaluate", browser.ApprovalRequestFingerprint("browser_evaluate", metadata), time.Now().Add(time.Minute)); !ok || operation != ask.OperationID {
		t.Fatalf("minted token does not verify: (%q, %v)", operation, ok)
	}
	if status, awaiting := leaseRow(t); status != "active" || awaiting != "" {
		t.Fatalf("lease after consumption = (%s, %s), want active with the operation cleared", status, awaiting)
	}

	// Single use: the spent approval cannot authorize again; the next ask
	// starts a fresh operation.
	nextAsk := authorize(context.Background(), "browser_evaluate", metadata)
	if nextAsk.Outcome != browser.OutcomeApprovalRequired || nextAsk.OperationID == ask.OperationID {
		t.Fatalf("ask after consumption = %+v, want a fresh operation (single use)", nextAsk)
	}
	secondPending := latestPendingID(t, "browser_evaluate")

	// Rejection fails closed and returns the lease to active.
	if resolved, err := d.ResolveIntercept(secondPending, "denied", "deny", "denied by wiring test"); err != nil || !resolved {
		t.Fatalf("resolve rejection: resolved=%v err=%v", resolved, err)
	}
	rejected := authorize(context.Background(), "browser_evaluate", metadata)
	if rejected.Allowed || rejected.Outcome != browser.OutcomeDenied {
		t.Fatalf("rejected call = %+v, want fail-closed denial", rejected)
	}
	if status, awaiting := leaseRow(t); status != "active" || awaiting != "" {
		t.Fatalf("lease after rejection = (%s, %s), want active", status, awaiting)
	}
}

func TestBrowserActionAuthorizerResolvesActiveTaskLease(t *testing.T) {
	key := []byte("unit-test-hmac-key-material-0099")
	leaseState := map[int64]browser.LeaseState{
		77: {Found: true, Status: db.BrowserLeaseStatusActive},
	}
	var enqueued int64
	flow, err := browser.NewApprovalFlow(browser.ApprovalFlowDeps{
		LoadLease: func(leaseID int64) (browser.LeaseState, error) {
			return leaseState[leaseID], nil
		},
		AwaitApproval: func(leaseID int64, operationID string) error {
			st := leaseState[leaseID]
			st.Status = db.BrowserLeaseStatusAwaitingApproval
			st.AwaitingOperation = operationID
			leaseState[leaseID] = st
			return nil
		},
		ClearApproval: func(leaseID int64, _ string) error {
			st := leaseState[leaseID]
			st.Status = db.BrowserLeaseStatusActive
			st.AwaitingOperation = ""
			leaseState[leaseID] = st
			return nil
		},
		BlockLease: func(leaseID int64, _ string) error {
			st := leaseState[leaseID]
			st.Status = db.BrowserLeaseStatusBlocked
			leaseState[leaseID] = st
			return nil
		},
		ConsumeApproval: func(int64, string) error { return nil },
		EnqueueApproval: func(_ context.Context, _ string, _ string, _ json.RawMessage) (int64, error) {
			enqueued++
			return enqueued, nil
		},
		ApprovalStatus: func(int64) (string, error) { return "pending", nil },
		Key:            key,
	})
	if err != nil {
		t.Fatalf("NewApprovalFlow: %v", err)
	}

	authorize := browserActionAuthorizerWithLookup(
		flow,
		func(leaseID int64) (int64, error) {
			if leaseID == 77 {
				return 42, nil
			}
			return 99, nil
		},
		func(taskID, intentID int64) (int64, error) {
			if taskID == 42 && intentID == 9 {
				return 77, nil
			}
			return 0, nil
		},
	)

	// Without task context, a lease-less MCP call must still deny fail-closed.
	if dec := authorize(context.Background(), "browser_evaluate", json.RawMessage(`{"function":"1+1"}`)); dec.Allowed || dec.Outcome != browser.OutcomeDenied {
		t.Fatalf("no-task lease-less call = %+v, want fail-closed denial", dec)
	}

	// Inside a task run with NO active lease, it must still deny fail-closed.
	noLeaseCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 43, IntentID: 1})
	if dec := authorize(noLeaseCtx, "browser_evaluate", json.RawMessage(`{"function":"1+1"}`)); dec.Allowed || dec.Outcome != browser.OutcomeDenied {
		t.Fatalf("task without active lease = %+v, want fail-closed denial", dec)
	}

	// Inside a task run WITH an active lease, standard Playwright MCP args (no lease_id)
	// must bind to the task/intent's active lease instead of failing with "no lease".
	taskCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 42, IntentID: 9})
	dec := authorize(taskCtx, "browser_evaluate", json.RawMessage(`{"function":"document.domain"}`))
	if dec.Outcome != browser.OutcomeApprovalRequired || dec.OperationID == "" {
		t.Fatalf("active-lease task call = %+v, want APPROVAL_REQUIRED bound to lease 77", dec)
	}

	// Explicit foreign lease_id must still be rejected.
	if foreign := authorize(taskCtx, "browser_evaluate", json.RawMessage(`{"function":"1","lease_id":88}`)); foreign.Allowed || foreign.Outcome != browser.OutcomeDenied || !strings.Contains(foreign.Message, "another task") {
		t.Fatalf("foreign explicit lease = %+v, want another-task denial", foreign)
	}
}

func TestBrowserActionAuthorizerLivePGAutoResolvesTaskLease(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	key := []byte("live-pg-auto-lease-hmac-key-0077")
	flow, err := browser.NewApprovalFlow(browserApprovalFlowDeps(d, key))
	if err != nil {
		t.Fatalf("NewApprovalFlow: %v", err)
	}
	authorize := browserActionAuthorizer(d, flow)

	task, err := d.CreateTask("live-pg-auto-lease", "live pg auto lease", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	// Before opening a lease, even a task-scoped call without lease_id must fail closed.
	taskCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: task.ID, IntentID: 123})
	if dec := authorize(taskCtx, "browser_evaluate", json.RawMessage(`{"function":"1+1"}`)); dec.Allowed || dec.Outcome != browser.OutcomeDenied {
		t.Fatalf("task without lease = %+v, want fail-closed denial", dec)
	}

	lease, err := d.BrowserLeases().Acquire(db.BrowserLease{
		TaskID: task.ID, Engine: "playwright-mcp",
		ProfilePath: fmt.Sprintf("/tmp/browser-policy-auto-%d", task.ID),
		Owner:       "policy-auto", ProxyPolicy: "none", UAPolicy: "default",
		ArtifactRoot: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE tool_name='browser_evaluate' AND task_id=$1`, fmt.Sprintf("%d", task.ID))
	})

	// With an active lease in Postgres, Playwright MCP args without lease_id must bind automatically.
	dec := authorize(taskCtx, "browser_evaluate", json.RawMessage(`{"function":"document.domain"}`))
	if dec.Outcome != browser.OutcomeApprovalRequired || dec.OperationID == "" {
		t.Fatalf("task with active lease #%d = %+v, want APPROVAL_REQUIRED", lease.ID, dec)
	}
}
