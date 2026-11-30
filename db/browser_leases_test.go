package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// openBrowserLeaseTestDB opens the isolated test database and follows the lazy
// llm_records/llm_usage table convention of the other archive tests, because
// the archive snapshot reads both tables.
func openBrowserLeaseTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open isolated browser lease test database: %v", err)
	}
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatalf("ensure LLM records table: %v", err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("ensure LLM usage table: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// browserLeaseCanary is a synthetic bearer credential. It must never appear in
// a stored row, an archive payload or an error string.
const browserLeaseCanary = "Bearer CANARY-bl-4c1f9a6e2d"

var browserLeaseForbiddenColumn = regexp.MustCompile(`(?i)(bearer|token|secret|password|passwd|credential|api_?key|sidecar|supervisor|launch|pgid)`)

func browserLeaseFixtureTask(t *testing.T, d *DB, description string) *Task {
	t.Helper()
	task, err := d.CreateTask(description, "browser lease store verification", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// DeleteTask keeps findings by design, so a test that links a finding to
	// its task must sweep them explicitly or they stay in the shared database.
	// Registered after the task cleanup, so it runs first.
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	t.Cleanup(func() { _, _ = d.DeleteFindingsByTask(task.ID) })
	return task
}

func browserLeaseCount(t *testing.T, d *DB, query string, args ...any) int {
	t.Helper()
	var count int
	if err := d.QueryRow(query, args...).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func browserLeaseStatusRow(t *testing.T, d *DB, leaseID int64) (status, awaiting, detail string) {
	t.Helper()
	if err := d.QueryRow(`SELECT status, awaiting_operation, last_detail FROM browser_leases WHERE id=$1`, leaseID).
		Scan(&status, &awaiting, &detail); err != nil {
		t.Fatal(err)
	}
	return status, awaiting, detail
}

func TestBrowserLeaseAcquireUniquenessAndEndpointGuard(t *testing.T) {
	d := openBrowserLeaseTestDB(t)
	store := d.BrowserLeases()
	task := browserLeaseFixtureTask(t, d, "browser lease acquire")

	intent, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"action": "verify lease store"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	finding, err := d.AddFinding(task.ID, intent, "xss", "lease link", "high", "", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	account := int64(7)
	expiry := time.Now().UTC().Add(time.Hour)

	lease, err := store.Acquire(BrowserLease{
		TaskID:       task.ID,
		IntentID:     &intent,
		FindingID:    &finding,
		AccountID:    &account,
		Engine:       "obscura-cdp",
		ProfilePath:  "data/protected/profiles/task-login",
		Owner:        "supervisor-1",
		ProxyPolicy:  "default-deny",
		UAPolicy:     "chrome-default",
		ExpiresAt:    &expiry,
		ArtifactRoot: fmt.Sprintf("data/protected/tasks/%d/browser/task-login", task.ID),
		Endpoint: map[string]any{
			"cdp_port":  9222,
			"ws_path":   "/devtools/browser",
			"transport": map[string]any{"host": "127.0.0.1", "tls": false},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if lease.ID == 0 || lease.TaskID != task.ID {
		t.Fatalf("stored lease identity is invalid: %+v", lease)
	}
	if lease.IntentID == nil || *lease.IntentID != intent || lease.FindingID == nil || *lease.FindingID != finding {
		t.Fatalf("stored lease links did not round trip: %+v", lease)
	}
	if lease.AccountID == nil || *lease.AccountID != account {
		t.Fatalf("stored account link did not round trip: %+v", lease)
	}
	if lease.Engine != "obscura-cdp" || lease.ProfilePath != "data/protected/profiles/task-login" || lease.Owner != "supervisor-1" {
		t.Fatalf("stored lease identity fields did not round trip: %+v", lease)
	}
	if lease.ProxyPolicy != "default-deny" || lease.UAPolicy != "chrome-default" {
		t.Fatalf("stored lease policies did not round trip: %+v", lease)
	}
	if lease.Status != BrowserLeaseStatusActive || lease.AwaitingOperation != "" {
		t.Fatalf("stored lease defaulted to %q/%q, want active with no pending operation", lease.Status, lease.AwaitingOperation)
	}
	if lease.ExpiresAt == nil || !lease.ExpiresAt.Equal(expiry.Truncate(time.Microsecond)) {
		t.Fatalf("stored expiry did not round trip: %+v", lease.ExpiresAt)
	}
	if lease.ArtifactRoot == "" || !strings.Contains(lease.ArtifactRoot, "data/protected/tasks/") {
		t.Fatalf("stored artifact root did not round trip: %q", lease.ArtifactRoot)
	}
	if lease.Endpoint["cdp_port"] != float64(9222) || lease.Endpoint["ws_path"] != "/devtools/browser" {
		t.Fatalf("stored endpoint did not round trip: %+v", lease.Endpoint)
	}
	transport, _ := lease.Endpoint["transport"].(map[string]any)
	if transport == nil || transport["host"] != "127.0.0.1" || transport["tls"] != false {
		t.Fatalf("nested endpoint metadata did not round trip: %+v", lease.Endpoint)
	}
	if lease.CreatedAt.IsZero() || lease.UpdatedAt.IsZero() {
		t.Fatalf("stored lease timestamps are missing: %+v", lease)
	}

	// The (task, engine, profile) pair is exclusive among non-terminal leases.
	if _, err := store.Acquire(BrowserLease{TaskID: task.ID, Engine: "obscura-cdp", ProfilePath: "data/protected/profiles/task-login", Owner: "supervisor-1"}); !errors.Is(err, ErrBrowserLeaseAlreadyHeld) {
		t.Fatalf("duplicate acquire error=%v", err)
	}
	if browserLeaseCount(t, d, `SELECT count(*) FROM browser_leases WHERE task_id=$1 AND engine='obscura-cdp' AND profile_path='data/protected/profiles/task-login'`, task.ID) != 1 {
		t.Fatal("the rejected duplicate still changed the row count")
	}
	// A different profile, engine or task holds independently.
	if _, err := store.Acquire(BrowserLease{TaskID: task.ID, Engine: "obscura-cdp", ProfilePath: "profiles/other", Owner: "supervisor-1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Acquire(BrowserLease{TaskID: task.ID, Engine: "playwright-mcp", ProfilePath: "data/protected/profiles/task-login", Owner: "supervisor-1"}); err != nil {
		t.Fatal(err)
	}
	peer := browserLeaseFixtureTask(t, d, "browser lease acquire peer")
	if _, err := store.Acquire(BrowserLease{TaskID: peer.ID, Engine: "obscura-cdp", ProfilePath: "data/protected/profiles/task-login", Owner: "supervisor-2"}); err != nil {
		t.Fatal(err)
	}

	// A terminal lease frees the pair for a fresh acquire.
	if err := store.Release(lease.ID, "supervisor-1"); err != nil {
		t.Fatal(err)
	}
	fresh, err := store.Acquire(BrowserLease{TaskID: task.ID, Engine: "obscura-cdp", ProfilePath: "data/protected/profiles/task-login", Owner: "supervisor-1"})
	if err != nil {
		t.Fatalf("a released profile was not acquirable again: %v", err)
	}
	if fresh.ID == lease.ID {
		t.Fatal("re-acquire reused the terminal lease row")
	}

	// The schema backs the store: raw SQL cannot smuggle a second non-terminal
	// lease, an unchecked status, a stray pending operation or a bearer-shaped
	// endpoint key past the same rules.
	if _, err := d.Exec(`INSERT INTO browser_leases(task_id,engine,profile_path,owner)
VALUES($1,'obscura-cdp','data/protected/profiles/task-login','raw')`, task.ID); err == nil {
		t.Fatal("the database accepted a duplicate non-terminal lease outside the store")
	}
	if _, err := d.Exec(`INSERT INTO browser_leases(task_id,engine,profile_path,owner,status)
VALUES($1,'e','p-raw-status','raw','paused')`, task.ID); err == nil {
		t.Fatal("the database accepted an unchecked lease status")
	}
	if _, err := d.Exec(`INSERT INTO browser_leases(task_id,engine,profile_path,owner,status,awaiting_operation)
VALUES($1,'e','p-raw-await','raw','active','op-raw')`, task.ID); err == nil {
		t.Fatal("the database accepted a pending operation outside awaiting_approval")
	}
	if _, err := d.Exec(`INSERT INTO browser_leases(task_id,engine,profile_path,owner,endpoint)
VALUES($1,'e','p-raw-bearer','raw',$2::jsonb)`, task.ID, `{"cdp_bearer":"`+browserLeaseCanary+`"}`); err == nil {
		t.Fatal("the database accepted a bearer-shaped endpoint key")
	}
	if _, err := d.Exec(`INSERT INTO browser_leases(task_id,engine,profile_path,owner,endpoint)
VALUES($1,'e','p-raw-nested','raw',$2::jsonb)`, task.ID, `{"transport":{"secret":"`+browserLeaseCanary+`"}}`); err == nil {
		t.Fatal("the database accepted a nested bearer-shaped endpoint key")
	}
	if _, err := d.Exec(`INSERT INTO browser_leases(task_id,engine,profile_path,owner,endpoint)
VALUES($1,'e','p-raw-array','raw',$2::jsonb)`, task.ID, `{"caps":[{"api_key":"`+browserLeaseCanary+`"}]}`); err == nil {
		t.Fatal("the database accepted an array-nested bearer-shaped endpoint key")
	}
	if _, err := d.Exec(`INSERT INTO browser_leases(task_id,engine,profile_path,owner,endpoint)
VALUES($1,'e','p-raw-array-deep','raw',$2::jsonb)`, task.ID, `{"transport":[{"auth":[{"bearer":"`+browserLeaseCanary+`"}]}]}`); err == nil {
		t.Fatal("the database accepted a deeply array-nested bearer-shaped endpoint key")
	}

	// The store rejects credential-shaped endpoint key names at any depth, and
	// the rejection never echoes the value.
	rejected := []map[string]any{
		{"bearer_token": browserLeaseCanary},
		{"CDP_SECRET": browserLeaseCanary},
		{"x-password": browserLeaseCanary},
		{"Api-Key": browserLeaseCanary},
		{"transport": map[string]any{"authorization_token": browserLeaseCanary}},
		{"capabilities": []any{map[string]any{"api_key": browserLeaseCanary}}},
	}
	for _, endpoint := range rejected {
		_, err := store.Acquire(BrowserLease{TaskID: task.ID, Engine: "guard", ProfilePath: "profiles/guard", Owner: "guard-owner", Endpoint: endpoint})
		if !errors.Is(err, ErrBrowserLeaseEndpointKey) {
			t.Fatalf("endpoint with a credential-shaped key was accepted: %v", endpoint)
		}
		if strings.Contains(err.Error(), browserLeaseCanary) {
			t.Fatalf("endpoint guard error leaked the canary value: %v", err)
		}
	}
	if browserLeaseCount(t, d, `SELECT count(*) FROM browser_leases WHERE engine='guard'`) != 0 {
		t.Fatal("a rejected endpoint guard acquire still stored a row")
	}

	// Input validation: identity fields and optional links are required shapes.
	badTask, badLink := int64(-1), int64(0)
	invalid := []BrowserLease{
		{Engine: "e", ProfilePath: "p", Owner: "o"},
		{TaskID: task.ID, ProfilePath: "p", Owner: "o"},
		{TaskID: task.ID, Engine: "e", Owner: "o"},
		{TaskID: task.ID, Engine: "e", ProfilePath: "p"},
		{TaskID: task.ID, Engine: "e", ProfilePath: "p-invalid", Owner: "o", Status: "paused"},
		{TaskID: task.ID, Engine: "e", ProfilePath: "p-invalid", Owner: "o", IntentID: &badTask},
		{TaskID: task.ID, Engine: "e", ProfilePath: "p-invalid", Owner: "o", FindingID: &badLink},
		{TaskID: task.ID, Engine: "e", ProfilePath: "p-invalid", Owner: "o", AccountID: &badLink},
		{TaskID: task.ID, Engine: "e", ProfilePath: "p-invalid", Owner: "o", AwaitingOperation: "op-1"},
		{TaskID: task.ID, Engine: "e", ProfilePath: "p-invalid", Owner: "o", Status: BrowserLeaseStatusAwaitingApproval},
	}
	for _, candidate := range invalid {
		if _, err := store.Acquire(candidate); err == nil {
			t.Fatalf("invalid lease was accepted: %+v", candidate)
		}
	}
}

func TestBrowserLeaseRenewAndReleaseAreOwnerChecked(t *testing.T) {
	d := openBrowserLeaseTestDB(t)
	store := d.BrowserLeases()
	task := browserLeaseFixtureTask(t, d, "browser lease renew")

	shortTTL := time.Now().UTC().Add(time.Minute)
	lease, err := store.Acquire(BrowserLease{
		TaskID: task.ID, Engine: "obscura-cdp", ProfilePath: "profiles/renew", Owner: "supervisor-1",
		ExpiresAt: &shortTTL, ArtifactRoot: "data/protected/tasks/browser/renew",
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := store.Renew(lease.ID, "supervisor-1", 0); err == nil {
		t.Fatal("a non-positive ttl renewed a lease")
	}
	if err := store.Renew(lease.ID, "intruder", time.Hour); !errors.Is(err, ErrBrowserLeaseOwnerMismatch) {
		t.Fatalf("a foreign owner renewed the lease: %v", err)
	}
	if err := store.Renew(lease.ID+100000, "supervisor-1", time.Hour); !errors.Is(err, ErrBrowserLeaseNotFound) {
		t.Fatalf("renewing a missing lease: %v", err)
	}
	if err := store.Renew(lease.ID, "supervisor-1", 30*time.Minute); err != nil {
		t.Fatal(err)
	}
	renewed, err := store.Recover(lease.ID, "supervisor-1")
	if err != nil {
		t.Fatal(err)
	}
	floor := time.Now().UTC().Add(29 * time.Minute)
	ceiling := time.Now().UTC().Add(31 * time.Minute)
	if renewed.ExpiresAt == nil || renewed.ExpiresAt.Before(floor) || renewed.ExpiresAt.After(ceiling) {
		t.Fatalf("renew did not extend the ttl into the expected window: %+v", renewed.ExpiresAt)
	}

	if err := store.Release(lease.ID, "intruder"); !errors.Is(err, ErrBrowserLeaseOwnerMismatch) {
		t.Fatalf("a foreign owner released the lease: %v", err)
	}
	if err := store.Release(lease.ID+100000, "supervisor-1"); !errors.Is(err, ErrBrowserLeaseNotFound) {
		t.Fatalf("releasing a missing lease: %v", err)
	}
	if err := store.Release(lease.ID, "supervisor-1"); err != nil {
		t.Fatal(err)
	}
	if status, awaiting, _ := browserLeaseStatusRow(t, d, lease.ID); status != BrowserLeaseStatusReleased || awaiting != "" {
		t.Fatalf("released lease is %q/%q", status, awaiting)
	}
	// Release is idempotent on an already released lease.
	if err := store.Release(lease.ID, "supervisor-1"); err != nil {
		t.Fatalf("second release failed: %v", err)
	}
	// A terminal lease cannot be renewed back to life.
	if err := store.Renew(lease.ID, "supervisor-1", time.Hour); !errors.Is(err, ErrBrowserLeaseTerminal) {
		t.Fatalf("a terminal lease was renewed: %v", err)
	}
	if browserLeaseCount(t, d, `SELECT count(*) FROM browser_leases WHERE task_id=$1`, task.ID) != 1 {
		t.Fatal("renew or release deleted lease rows")
	}
	if browserLeaseCount(t, d, `SELECT count(*) FROM browser_leases WHERE id=$1 AND artifact_root='data/protected/tasks/browser/renew'`, lease.ID) != 1 {
		t.Fatal("release or renew damaged the artifact root")
	}
}

func TestBrowserLeaseStatusTransitionsAndApproval(t *testing.T) {
	d := openBrowserLeaseTestDB(t)
	store := d.BrowserLeases()
	task := browserLeaseFixtureTask(t, d, "browser lease status")

	lease, err := store.Acquire(BrowserLease{TaskID: task.ID, Engine: "obscura-mcp", ProfilePath: "profiles/status", Owner: "supervisor-1"})
	if err != nil {
		t.Fatal(err)
	}

	// Non-terminal transitions are freely available to the supervisor.
	for _, status := range []string{BrowserLeaseStatusDegraded, BrowserLeaseStatusBlocked, BrowserLeaseStatusActive} {
		if err := store.SetStatus(lease.ID, status, "transition probe "+status); err != nil {
			t.Fatalf("SetStatus(%s): %v", status, err)
		}
		if got, _, _ := browserLeaseStatusRow(t, d, lease.ID); got != status {
			t.Fatalf("status=%q want %q", got, status)
		}
	}

	// The detail is the honest annotation persisted with the transition.
	if err := store.SetStatus(lease.ID, BrowserLeaseStatusDegraded, "the CDP connection is unstable"); err != nil {
		t.Fatal(err)
	}
	if _, _, detail := browserLeaseStatusRow(t, d, lease.ID); detail != "the CDP connection is unstable" {
		t.Fatalf("last_detail=%q", detail)
	}

	// awaiting_approval requires the operation id and stores it.
	if err := store.SetStatus(lease.ID, BrowserLeaseStatusAwaitingApproval, "   "); err == nil {
		t.Fatal("awaiting approval without an operation id was accepted")
	}
	if err := store.SetStatus(lease.ID, BrowserLeaseStatusAwaitingApproval, "op-download-77"); err != nil {
		t.Fatal(err)
	}
	if status, awaiting, _ := browserLeaseStatusRow(t, d, lease.ID); status != BrowserLeaseStatusAwaitingApproval || awaiting != "op-download-77" {
		t.Fatalf("awaiting state is %q/%q", status, awaiting)
	}

	// Consuming a mismatched operation fails closed and leaves the lease waiting.
	if err := store.ConsumeApproval(lease.ID, "op-download-99"); !errors.Is(err, ErrBrowserLeaseOperationMismatch) {
		t.Fatalf("a mismatched operation was consumed: %v", err)
	}
	if status, awaiting, _ := browserLeaseStatusRow(t, d, lease.ID); status != BrowserLeaseStatusAwaitingApproval || awaiting != "op-download-77" {
		t.Fatalf("the failed consume mutated the lease: %q/%q", status, awaiting)
	}

	// The matching operation clears the pending state and returns the lease to active.
	if err := store.ConsumeApproval(lease.ID, "op-download-77"); err != nil {
		t.Fatal(err)
	}
	if status, awaiting, _ := browserLeaseStatusRow(t, d, lease.ID); status != BrowserLeaseStatusActive || awaiting != "" {
		t.Fatalf("the consumed approval left %q/%q", status, awaiting)
	}
	// An approval authorizes exactly one use.
	if err := store.ConsumeApproval(lease.ID, "op-download-77"); !errors.Is(err, ErrBrowserLeaseOperationMismatch) {
		t.Fatalf("a consumed approval was consumed twice: %v", err)
	}
	if err := store.ConsumeApproval(lease.ID+100000, "op-download-77"); !errors.Is(err, ErrBrowserLeaseNotFound) {
		t.Fatalf("consuming an approval for a missing lease: %v", err)
	}

	// Leaving awaiting_approval by status clears the pending operation.
	if err := store.SetStatus(lease.ID, BrowserLeaseStatusAwaitingApproval, "op-timeout-88"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetStatus(lease.ID, BrowserLeaseStatusBlocked, "approval timed out"); err != nil {
		t.Fatal(err)
	}
	if status, awaiting, _ := browserLeaseStatusRow(t, d, lease.ID); status != BrowserLeaseStatusBlocked || awaiting != "" {
		t.Fatalf("the timeout transition left %q/%q", status, awaiting)
	}

	// Invalid statuses are rejected by the store and by the schema CHECK.
	if err := store.SetStatus(lease.ID, "paused", ""); !errors.Is(err, ErrBrowserLeaseStatusInvalid) {
		t.Fatalf("an invalid status was accepted: %v", err)
	}
	if err := store.SetStatus(lease.ID+100000, BrowserLeaseStatusActive, ""); !errors.Is(err, ErrBrowserLeaseNotFound) {
		t.Fatalf("setting the status of a missing lease: %v", err)
	}
	if _, err := d.Exec(`UPDATE browser_leases SET status='paused' WHERE id=$1`, lease.ID); err == nil {
		t.Fatal("the database accepted an unchecked status outside the store")
	}

	// Terminal statuses never return to a non-terminal one.
	if err := store.SetStatus(lease.ID, BrowserLeaseStatusFailed, "the restart budget was exceeded"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetStatus(lease.ID, BrowserLeaseStatusActive, "revive"); !errors.Is(err, ErrBrowserLeaseTerminal) {
		t.Fatalf("a terminal lease was revived: %v", err)
	}
	// Terminal-to-terminal stays available for cleanup bookkeeping.
	if err := store.SetStatus(lease.ID, BrowserLeaseStatusReleased, "released after failure cleanup"); err != nil {
		t.Fatalf("a terminal-to-terminal transition was rejected: %v", err)
	}
}

func TestBrowserLeaseReapExpiredPreservesArtifacts(t *testing.T) {
	d := openBrowserLeaseTestDB(t)
	store := d.BrowserLeases()
	task := browserLeaseFixtureTask(t, d, "browser lease reap")

	now := time.Now().UTC()
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)
	expired, err := store.Acquire(BrowserLease{
		TaskID: task.ID, Engine: "obscura-cdp", ProfilePath: "profiles/expired", Owner: "supervisor-1",
		ExpiresAt: &past, ArtifactRoot: "data/protected/tasks/browser/expired",
	})
	if err != nil {
		t.Fatal(err)
	}
	awaiting, err := store.Acquire(BrowserLease{
		TaskID: task.ID, Engine: "obscura-cdp", ProfilePath: "profiles/awaiting", Owner: "supervisor-1",
		ExpiresAt: &past, ArtifactRoot: "data/protected/tasks/browser/awaiting",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetStatus(awaiting.ID, BrowserLeaseStatusAwaitingApproval, "op-reap-1"); err != nil {
		t.Fatal(err)
	}
	live, err := store.Acquire(BrowserLease{
		TaskID: task.ID, Engine: "obscura-cdp", ProfilePath: "profiles/live", Owner: "supervisor-1",
		ExpiresAt: &future, ArtifactRoot: "data/protected/tasks/browser/live",
	})
	if err != nil {
		t.Fatal(err)
	}
	eternal, err := store.Acquire(BrowserLease{
		TaskID: task.ID, Engine: "obscura-cdp", ProfilePath: "profiles/eternal", Owner: "supervisor-1",
		ArtifactRoot: "data/protected/tasks/browser/eternal",
	})
	if err != nil {
		t.Fatal(err)
	}

	reaped, err := store.ReapExpired(now)
	if err != nil {
		t.Fatal(err)
	}
	want := []int64{expired.ID, awaiting.ID}
	if expired.ID > awaiting.ID {
		want[0], want[1] = want[1], want[0]
	}
	if len(reaped) != len(want) || reaped[0] != want[0] || reaped[1] != want[1] {
		t.Fatalf("reaped=%v want=%v", reaped, want)
	}

	// The reaper marks; it never deletes rows or artifact roots.
	for _, id := range want {
		var status, awaitingOp, root string
		if err := d.QueryRow(`SELECT status, awaiting_operation, artifact_root FROM browser_leases WHERE id=$1`, id).
			Scan(&status, &awaitingOp, &root); err != nil {
			t.Fatal(err)
		}
		if status != BrowserLeaseStatusExpired || awaitingOp != "" || root == "" {
			t.Fatalf("reaped lease %d is %q/%q root=%q", id, status, awaitingOp, root)
		}
	}
	if browserLeaseCount(t, d, `SELECT count(*) FROM browser_leases WHERE task_id=$1`, task.ID) != 4 {
		t.Fatal("the reaper deleted lease rows")
	}
	if status, _, _ := browserLeaseStatusRow(t, d, live.ID); status != BrowserLeaseStatusActive {
		t.Fatalf("an unexpired lease was reaped: %q", status)
	}
	if status, _, _ := browserLeaseStatusRow(t, d, eternal.ID); status != BrowserLeaseStatusActive {
		t.Fatalf("a lease without expiry was reaped: %q", status)
	}
	// Reaping is idempotent.
	again, err := store.ReapExpired(now)
	if err != nil || len(again) != 0 {
		t.Fatalf("second reap=%v err=%v", again, err)
	}
}

func TestBrowserLeaseRecoverRejectsForeignOwners(t *testing.T) {
	d := openBrowserLeaseTestDB(t)
	store := d.BrowserLeases()
	task := browserLeaseFixtureTask(t, d, "browser lease recover")

	expiry := time.Now().UTC().Add(2 * time.Hour)
	lease, err := store.Acquire(BrowserLease{
		TaskID: task.ID, Engine: "obscura-cdp", ProfilePath: "profiles/recover", Owner: "supervisor-a",
		ProxyPolicy: "default-deny", UAPolicy: "chrome-default", ExpiresAt: &expiry,
		ArtifactRoot: "data/protected/tasks/browser/recover",
		Endpoint:     map[string]any{"cdp_port": 9223},
	})
	if err != nil {
		t.Fatal(err)
	}

	recovered, err := store.Recover(lease.ID, "supervisor-a")
	if err != nil {
		t.Fatal(err)
	}
	if recovered.ID != lease.ID || recovered.Owner != "supervisor-a" || recovered.Engine != lease.Engine ||
		recovered.ProfilePath != lease.ProfilePath || recovered.Status != lease.Status ||
		recovered.ArtifactRoot != lease.ArtifactRoot || recovered.Endpoint["cdp_port"] != float64(9223) {
		t.Fatalf("recovered lease did not round trip: %+v", recovered)
	}

	if _, err := store.Recover(lease.ID, "supervisor-b"); !errors.Is(err, ErrBrowserLeaseOwnerMismatch) {
		t.Fatalf("a foreign owner recovered the lease: %v", err)
	}
	if _, err := store.Recover(lease.ID+100000, "supervisor-a"); !errors.Is(err, ErrBrowserLeaseNotFound) {
		t.Fatalf("recovering a missing lease: %v", err)
	}

	// A terminal lease is returned honestly with its terminal status; recover
	// never revives it and never invents liveness.
	if err := store.SetStatus(lease.ID, BrowserLeaseStatusFailed, "crash custody probe"); err != nil {
		t.Fatal(err)
	}
	after, err := store.Recover(lease.ID, "supervisor-a")
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != BrowserLeaseStatusFailed {
		t.Fatalf("recover masked the terminal status: %q", after.Status)
	}
}

func snapshotBrowserLeaseArchive(t *testing.T, d *DB, taskID int64) (*TaskArchive, *TaskArchiveSnapshot) {
	t.Helper()
	if err := d.SetPaused(taskID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archive.ID {
		t.Fatalf("claim browser lease archive fixture: archive=%+v err=%v", claimed, err)
	}
	snapshot, err := d.SnapshotTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	return archive, snapshot
}

// browserLeaseArchiveFixture creates one task holding a fully linked lease and
// returns its claimed archive plus snapshot.
func browserLeaseArchiveFixture(t *testing.T, d *DB) (*TaskArchive, *TaskArchiveSnapshot, BrowserLease, int64, int64) {
	t.Helper()
	task := browserLeaseFixtureTask(t, d, "browser lease archive")
	intent, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"action": "archive round trip"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	finding, err := d.AddFinding(task.ID, intent, "xss", "archive link", "medium", "", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	account := int64(11)
	expiry := time.Now().UTC().Add(2 * time.Hour)
	lease, err := d.BrowserLeases().Acquire(BrowserLease{
		TaskID: task.ID, IntentID: &intent, FindingID: &finding, AccountID: &account,
		Engine: "obscura-cdp", ProfilePath: "profiles/archive", Owner: "supervisor-1",
		ProxyPolicy: "default-deny", UAPolicy: "chrome-default", ExpiresAt: &expiry,
		ArtifactRoot: fmt.Sprintf("data/protected/tasks/%d/browser/archive", task.ID),
		Endpoint:     map[string]any{"cdp_port": 9224, "ws_path": "/devtools/browser"},
	})
	if err != nil {
		t.Fatal(err)
	}
	archive, snapshot := snapshotBrowserLeaseArchive(t, d, task.ID)
	return archive, snapshot, lease, intent, finding
}

func browserLeaseClaimRestore(t *testing.T, d *DB, archive *TaskArchive, snapshot *TaskArchiveSnapshot) ([]string, error) {
	t.Helper()
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("claim browser lease restore: archive=%+v err=%v", claimed, err)
	}
	return d.RestoreTaskArchive(archive.ID, snapshot, 0)
}

func browserLeaseArchiveRows(t *testing.T, raw json.RawMessage) []map[string]any {
	t.Helper()
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestBrowserLeaseArchiveRoundTrip(t *testing.T) {
	d := openBrowserLeaseTestDB(t)
	store := d.BrowserLeases()
	archive, snapshot, lease, intent, finding := browserLeaseArchiveFixture(t, d)

	if snapshot.DataCounts["browser_leases"] != 1 || rawRowCount(snapshot.Tables["browser_leases"]) != 1 {
		t.Fatalf("browser lease snapshot counts=%v", snapshot.DataCounts)
	}

	// The supervisor.json sidecar never enters the database: the manifest has
	// no sidecar concept and carries no credential payload.
	manifest, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(manifest), browserLeaseCanary) {
		t.Fatal("the archive manifest contains the canary bearer value")
	}
	// The sidecar is a filesystem artifact under the lease's protected root;
	// the word "supervisor" alone is a legitimate owner name, so the probe
	// targets the sidecar file and concept by name.
	if strings.Contains(string(manifest), "supervisor.json") || strings.Contains(string(manifest), "sidecar") {
		t.Fatal("the archive manifest carries a supervisor sidecar concept")
	}
	columns, err := d.Query(`SELECT column_name FROM information_schema.columns WHERE table_name='browser_leases'`)
	if err != nil {
		t.Fatal(err)
	}
	for columns.Next() {
		var column string
		if err := columns.Scan(&column); err != nil {
			columns.Close()
			t.Fatal(err)
		}
		if browserLeaseForbiddenColumn.MatchString(column) {
			columns.Close()
			t.Fatalf("browser_leases has a credential-shaped column %q that could hold the sidecar", column)
		}
	}
	if err := columns.Err(); err != nil {
		columns.Close()
		t.Fatal(err)
	}
	columns.Close()

	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/browser-lease-task.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	if browserLeaseCount(t, d, `SELECT count(*) FROM browser_leases WHERE task_id=$1`, snapshot.TaskID) != 0 {
		t.Fatal("archive compaction left hot browser lease rows")
	}

	// Occupy the archived lease id with another task's lease so restore must
	// reallocate it.
	blocker, err := d.CreateTask("browser lease id blocker", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(blocker.ID) })
	var blockerID int64
	if err := d.QueryRow(`INSERT INTO browser_leases(id,task_id,engine,profile_path,owner)
VALUES($1,$2,'blocker','profiles/blocker','blocker-owner') RETURNING id`, lease.ID, blocker.ID).Scan(&blockerID); err != nil {
		t.Fatal(err)
	}

	warnings, err := browserLeaseClaimRestore(t, d, archive, snapshot)
	if err != nil {
		t.Fatalf("restore browser lease archive: %v (warnings=%v)", err, warnings)
	}
	if !strings.Contains(strings.Join(warnings, " "), fmt.Sprintf("Browser lease ID %d was already taken", lease.ID)) {
		t.Fatalf("collision remap warning missing: %q", warnings)
	}

	// A restored lease is neutralised (released, paths dropped - see
	// neutralizeArchivedLeaseRow), so it is found by task and engine, not by the
	// archived profile path.
	var restoredID int64
	if err := d.QueryRow(`SELECT id FROM browser_leases WHERE task_id=$1 AND engine=$2 ORDER BY id DESC LIMIT 1`,
		snapshot.TaskID, lease.Engine).Scan(&restoredID); err != nil {
		t.Fatal(err)
	}
	if restoredID == lease.ID {
		t.Fatalf("the colliding lease id was not reallocated: %d", restoredID)
	}
	restored, err := store.Recover(restoredID, lease.Owner)
	if err != nil {
		t.Fatal(err)
	}
	// Identity fields the restore must keep.
	if restored.TaskID != snapshot.TaskID || restored.Engine != lease.Engine ||
		restored.Owner != lease.Owner || restored.ProxyPolicy != lease.ProxyPolicy || restored.UAPolicy != lease.UAPolicy {
		t.Fatalf("restored lease lost identity fields: %+v", restored)
	}
	// The state that must NOT be carried over from the source installation: a live
	// status, an expiry, its directories and its engine endpoint.
	if restored.Status != BrowserLeaseStatusReleased {
		t.Fatalf("restored lease status = %q, want released", restored.Status)
	}
	if restored.ExpiresAt != nil {
		t.Fatalf("restored lease kept an expiry: %v", restored.ExpiresAt)
	}
	if restored.ArtifactRoot != "" {
		t.Fatalf("restored lease kept the archived artifact root %q", restored.ArtifactRoot)
	}
	if strings.HasPrefix(restored.ProfilePath, "/") || strings.Contains(restored.ProfilePath, "profiles/archive") {
		t.Fatalf("restored lease kept a source profile path %q", restored.ProfilePath)
	}
	if restored.IntentID == nil || *restored.IntentID != intent || restored.FindingID == nil || *restored.FindingID != finding {
		t.Fatalf("restored lease lost its graph links: %+v", restored)
	}
	if restored.AccountID == nil || *restored.AccountID != 11 {
		t.Fatalf("restored lease lost its account link: %+v", restored)
	}
	if len(restored.Endpoint) != 0 {
		t.Fatalf("restored lease kept the source engine endpoint: %+v", restored.Endpoint)
	}

	// The blocker row keeps its own id and the restore left exactly one lease
	// for the restored task.
	if browserLeaseCount(t, d, `SELECT count(*) FROM browser_leases WHERE task_id=$1`, snapshot.TaskID) != 1 {
		t.Fatal("restore duplicated the task's lease rows")
	}
	if browserLeaseCount(t, d, `SELECT count(*) FROM browser_leases WHERE id=$1`, blockerID) != 1 {
		t.Fatal("restore disturbed the colliding row")
	}
	if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
}

func TestBrowserLeaseArchiveStrictDecodeAndLegacyTolerance(t *testing.T) {
	t.Run("blank legacy tables restore as zero rows", func(t *testing.T) {
		d := openBrowserLeaseTestDB(t)
		archive, snapshot, _, _, _ := browserLeaseArchiveFixture(t, d)
		if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/bl-blank.tar.zst", "abc", 10, 5); err != nil {
			t.Fatal(err)
		}
		snapshot.Tables["browser_leases"] = json.RawMessage("  \n\t")
		if _, err := browserLeaseClaimRestore(t, d, archive, snapshot); err != nil {
			t.Fatalf("blank legacy browser leases failed the restore: %v", err)
		}
		if browserLeaseCount(t, d, `SELECT count(*) FROM browser_leases WHERE task_id=$1`, snapshot.TaskID) != 0 {
			t.Fatal("the blank legacy table produced lease rows")
		}
		live, err := d.GetTask(snapshot.TaskID)
		if err != nil || live == nil {
			t.Fatalf("the blank-table restore did not make the task live: %+v err=%v", live, err)
		}
		if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("malformed rows fail the whole restore", func(t *testing.T) {
		d := openBrowserLeaseTestDB(t)
		archive, snapshot, _, _, _ := browserLeaseArchiveFixture(t, d)
		if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/bl-malformed.tar.zst", "abc", 10, 5); err != nil {
			t.Fatal(err)
		}
		snapshot.Tables["browser_leases"] = json.RawMessage(`[{"id":1}] trailing`)
		if _, err := browserLeaseClaimRestore(t, d, archive, snapshot); err == nil {
			t.Fatal("malformed browser lease rows were silently restored or skipped")
		} else if !strings.Contains(err.Error(), "browser_leases") {
			t.Fatalf("the malformed row error omitted the table name: %v", err)
		}
		var archived, leaseRows, findingRows int
		if err := d.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1 AND archived_at IS NOT NULL AND deleted_at IS NOT NULL`, snapshot.TaskID).Scan(&archived); err != nil {
			t.Fatal(err)
		}
		if err := d.QueryRow(`SELECT count(*) FROM browser_leases WHERE task_id=$1`, snapshot.TaskID).Scan(&leaseRows); err != nil {
			t.Fatal(err)
		}
		if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, snapshot.TaskID).Scan(&findingRows); err != nil {
			t.Fatal(err)
		}
		if archived != 1 || leaseRows != 0 || findingRows != 0 {
			t.Fatalf("the malformed restore partially committed: archived=%d leases=%d findings=%d", archived, leaseRows, findingRows)
		}
	})

	t.Run("dangling intent and finding links are nulled with warnings", func(t *testing.T) {
		d := openBrowserLeaseTestDB(t)
		archive, snapshot, _, _, _ := browserLeaseArchiveFixture(t, d)
		if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/bl-dangling.tar.zst", "abc", 10, 5); err != nil {
			t.Fatal(err)
		}
		rows := browserLeaseArchiveRows(t, snapshot.Tables["browser_leases"])
		rows[0]["finding_id"] = 424242
		rows[0]["intent_id"] = 424243
		encoded, err := json.Marshal(rows)
		if err != nil {
			t.Fatal(err)
		}
		snapshot.Tables["browser_leases"] = encoded
		warnings, err := browserLeaseClaimRestore(t, d, archive, snapshot)
		if err != nil {
			t.Fatalf("dangling links failed the restore: %v", err)
		}
		joined := strings.Join(warnings, " ")
		if !strings.Contains(joined, "Finding 424242") || !strings.Contains(joined, "Intent node 424243") {
			t.Fatalf("dangling link warnings missing: %q", warnings)
		}
		var findingID, intentID sql.NullInt64
		if err := d.QueryRow(`SELECT finding_id, intent_id FROM browser_leases WHERE task_id=$1`, snapshot.TaskID).
			Scan(&findingID, &intentID); err != nil {
			t.Fatal(err)
		}
		if findingID.Valid || intentID.Valid {
			t.Fatalf("dangling links were restored as %v/%v", findingID, intentID)
		}
		if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("crafted bearer endpoint never reaches the database", func(t *testing.T) {
		d := openBrowserLeaseTestDB(t)
		archive, snapshot, _, _, _ := browserLeaseArchiveFixture(t, d)
		if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/bl-crafted.tar.zst", "abc", 10, 5); err != nil {
			t.Fatal(err)
		}
		rows := browserLeaseArchiveRows(t, snapshot.Tables["browser_leases"])
		rows[0]["endpoint"] = map[string]any{"cdp_bearer": browserLeaseCanary}
		encoded, err := json.Marshal(rows)
		if err != nil {
			t.Fatal(err)
		}
		snapshot.Tables["browser_leases"] = encoded
		// The archived endpoint is no longer copied at all (neutralizeArchivedLeaseRow),
		// so the smuggling is impossible by construction rather than by a validator
		// catching it: the restore succeeds and the row carries no endpoint.
		if _, err := browserLeaseClaimRestore(t, d, archive, snapshot); err != nil {
			t.Fatalf("restore: %v", err)
		}
		if browserLeaseCount(t, d, `SELECT count(*) FROM browser_leases WHERE endpoint <> '{}'::jsonb`) != 0 {
			t.Fatal("a restored lease carried endpoint content")
		}
		if browserLeaseCount(t, d, `SELECT count(*) FROM browser_leases WHERE endpoint::text LIKE '%'||$1||'%'`, browserLeaseCanary) != 0 {
			t.Fatal("the canary bearer value reached the database")
		}
	})

	t.Run("crafted array-nested bearer endpoint never reaches the database", func(t *testing.T) {
		d := openBrowserLeaseTestDB(t)
		archive, snapshot, _, _, _ := browserLeaseArchiveFixture(t, d)
		if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/bl-crafted-arr.tar.zst", "abc", 10, 5); err != nil {
			t.Fatal(err)
		}
		rows := browserLeaseArchiveRows(t, snapshot.Tables["browser_leases"])
		rows[0]["endpoint"] = map[string]any{
			"caps": []any{map[string]any{
				"profile": map[string]any{"api_key": browserLeaseCanary},
			}},
		}
		encoded, err := json.Marshal(rows)
		if err != nil {
			t.Fatal(err)
		}
		snapshot.Tables["browser_leases"] = encoded
		if _, err := browserLeaseClaimRestore(t, d, archive, snapshot); err != nil {
			t.Fatalf("restore: %v", err)
		}
		if browserLeaseCount(t, d, `SELECT count(*) FROM browser_leases WHERE jsonb_typeof(endpoint) <> 'object' OR endpoint <> '{}'::jsonb`) != 0 {
			t.Fatal("a restored lease carried array-nested endpoint content")
		}
		if browserLeaseCount(t, d, `SELECT count(*) FROM browser_leases WHERE endpoint::text LIKE '%'||$1||'%'`, browserLeaseCanary) != 0 {
			t.Fatal("the array-nested canary bearer value reached the database")
		}
	})
}

func TestBrowserLeaseHardDeleteCascade(t *testing.T) {
	d := openBrowserLeaseTestDB(t)
	store := d.BrowserLeases()
	task := browserLeaseFixtureTask(t, d, "browser lease cascade")
	other := browserLeaseFixtureTask(t, d, "browser lease cascade peer")

	intent, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"action": "cascade probe"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	finding, err := d.AddFinding(task.ID, 0, "xss", "cascade link", "low", "", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	// This test hard-deletes its task, which detaches the finding (task_id goes
	// NULL), so the fixture's task-keyed sweep can no longer find it: delete it
	// by id.
	t.Cleanup(func() { _, _ = d.DeleteFinding(finding) })
	if _, err := store.Acquire(BrowserLease{
		TaskID: task.ID, IntentID: &intent, FindingID: &finding,
		Engine: "obscura-cdp", ProfilePath: "profiles/cascade", Owner: "supervisor-1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Acquire(BrowserLease{
		TaskID: other.ID, Engine: "obscura-cdp", ProfilePath: "profiles/cascade", Owner: "supervisor-2",
	}); err != nil {
		t.Fatal(err)
	}

	// Hard delete cascades the task-scoped lease rows only.
	if err := d.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	if browserLeaseCount(t, d, `SELECT count(*) FROM browser_leases WHERE task_id=$1`, task.ID) != 0 {
		t.Fatal("hard delete left the task's browser leases behind")
	}
	if browserLeaseCount(t, d, `SELECT count(*) FROM browser_leases WHERE task_id=$1`, other.ID) != 1 {
		t.Fatal("hard delete removed another task's browser lease")
	}

	// Deleting a referenced finding or intent node detaches the link instead
	// of deleting the lease.
	otherIntent, err := d.Exploration(other.ExplorationID).AddIntent(map[string]any{"action": "detach probe"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	otherFinding, err := d.AddFinding(other.ID, otherIntent, "xss", "detach link", "low", "", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	detachable, err := store.Acquire(BrowserLease{
		TaskID: other.ID, IntentID: &otherIntent, FindingID: &otherFinding,
		Engine: "obscura-cdp", ProfilePath: "profiles/detach", Owner: "supervisor-2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteFinding(otherFinding); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM exploration_nodes WHERE id=$1`, otherIntent); err != nil {
		t.Fatal(err)
	}
	var findingID, intentID sql.NullInt64
	if err := d.QueryRow(`SELECT finding_id, intent_id FROM browser_leases WHERE id=$1`, detachable.ID).
		Scan(&findingID, &intentID); err != nil {
		t.Fatal(err)
	}
	if findingID.Valid || intentID.Valid {
		t.Fatalf("detached links survived as %v/%v", findingID, intentID)
	}
	if browserLeaseCount(t, d, `SELECT count(*) FROM browser_leases WHERE id=$1`, detachable.ID) != 1 {
		t.Fatal("deleting a linked finding or node deleted the lease")
	}
}

// Review finding p3-core-14(b): Release was WHERE id AND owner with no status guard, so
// releasing a `failed` or `expired` lease rewrote it as `released` and destroyed the
// record of how it actually ended (SetStatus guards this; Release did not).
func TestBrowserLeaseReleaseKeepsTerminalStatusHonest(t *testing.T) {
	d := openBrowserLeaseTestDB(t)
	store := d.BrowserLeases()
	task, err := d.CreateTask("lease release status", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	for _, terminal := range []string{BrowserLeaseStatusFailed, BrowserLeaseStatusExpired} {
		lease, err := store.Acquire(BrowserLease{TaskID: task.ID, Engine: "obscura-cdp", Owner: "worker-a", ProfilePath: "profiles/task/main"})
		if err != nil {
			t.Fatalf("acquire: %v", err)
		}
		if err := store.SetStatus(lease.ID, terminal, "engine died"); err != nil {
			t.Fatalf("set status: %v", err)
		}
		_ = store.Release(lease.ID, "worker-a")
		read, err := store.Recover(lease.ID, "worker-a")
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		// The lease ends as `released` (close is a user action and must complete), but
		// how it actually ended is preserved in the annotation rather than erased.
		if read.Status != BrowserLeaseStatusReleased {
			t.Fatalf("release of a %s lease left status %q", terminal, read.Status)
		}
		var detail string
		if err := d.QueryRow(`SELECT last_detail FROM browser_leases WHERE id=$1`, lease.ID).Scan(&detail); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(detail, "released after "+terminal) {
			t.Fatalf("the %s record was lost: %q", terminal, detail)
		}
	}
}

// Review finding p3-core-14(c): an archived lease came back verbatim - non-terminal
// status, future expiry and the SOURCE installation's absolute artifact_root and
// profile_path - so the server would MkdirAll/Chmod that directory on the next open by
// lease id and write sidecars and evidence into it. A crafted archive could therefore
// aim a lease at any directory.
func TestArchivedLeaseRowsAreRestoredAsReleasedHistory(t *testing.T) {
	row := map[string]any{
		"id":                 float64(7),
		"task_id":            float64(3),
		"engine":             "obscura-cdp",
		"owner":              "worker-a",
		"status":             "active",
		"profile_path":       "/home/source-install/data/protected/tasks/3/browser/profiles/obscura-cdp",
		"artifact_root":      "/home/source-install/data/protected/tasks/3/browser",
		"awaiting_operation": "",
		"endpoint":           map[string]any{"url": "ws://127.0.0.1:9222"},
		"expires_at":         "2312-02-01T06:56:11Z",
	}
	neutralizeArchivedLeaseRow(row, 42, 9001)

	if got := row["status"]; got != BrowserLeaseStatusReleased {
		t.Fatalf("status = %v, want released: a restored lease is history, not a live engine", got)
	}
	if row["expires_at"] != nil {
		t.Fatalf("expires_at = %v, want cleared", row["expires_at"])
	}
	if got := row["artifact_root"]; got != "" {
		t.Fatalf("artifact_root = %v: the source installation's directory must not survive the restore", got)
	}
	if got, _ := row["profile_path"].(string); strings.Contains(got, "source-install") || strings.HasPrefix(got, "/") {
		t.Fatalf("profile_path = %q, want a relative placeholder that cannot reach another installation", got)
	}
	if _, exists := row["endpoint"].(map[string]any); !exists {
		t.Fatal("endpoint must stay an object, not be dropped")
	}
	if len(row["endpoint"].(map[string]any)) != 0 {
		t.Fatalf("endpoint = %v, want cleared: it names the source engine", row["endpoint"])
	}
}

// The wiring, not just the helper: a lease archived while live must come back through
// the REAL restore path as a released historical row whose paths do not name the source
// installation.
func TestArchiveRestoreNeutralizesTheRestoredLease(t *testing.T) {
	d := openBrowserLeaseTestDB(t)
	archive, snapshot, lease, _, _ := browserLeaseArchiveFixture(t, d)
	// The archive must reach its completed state before a restore job may claim it.
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/lease-restore.tar.zst", "abc", 100, 50); err != nil {
		t.Fatalf("complete archive: %v", err)
	}
	if _, err := browserLeaseClaimRestore(t, d, archive, snapshot); err != nil {
		t.Fatalf("restore: %v", err)
	}
	restored, err := restoredLeaseByTask(d, snapshot)
	if err != nil {
		t.Fatalf("read restored lease: %v", err)
	}
	if restored.Status != BrowserLeaseStatusReleased {
		t.Fatalf("restored lease status = %q, want released: a live-looking lease from another installation is a hazard", restored.Status)
	}
	if restored.ExpiresAt != nil {
		t.Fatalf("restored lease kept its expiry (%s)", restored.ExpiresAt)
	}
	if restored.ArtifactRoot == lease.ArtifactRoot {
		t.Fatalf("restored lease kept the archived artifact root %q", restored.ArtifactRoot)
	}
	if strings.Contains(restored.ProfilePath, "profiles/archive") {
		t.Fatalf("restored lease kept the archived profile path %q", restored.ProfilePath)
	}
}

// restoredLeaseByTask finds the lease the restore created for the snapshot's task.
func restoredLeaseByTask(d *DB, snapshot *TaskArchiveSnapshot) (BrowserLease, error) {
	var lease BrowserLease
	rows, err := d.Query(`SELECT ` + browserLeaseColumns + ` FROM browser_leases ORDER BY id DESC LIMIT 1`)
	if err != nil {
		return lease, err
	}
	defer rows.Close()
	if !rows.Next() {
		return lease, errors.New("no lease row after restore")
	}
	return scanBrowserLease(rows)
}

// Closing a session whose engine already failed must succeed without rewriting the
// failure record: that is what the e2e close path does after a crash.
func TestBrowserLeaseReleaseOnAFailedLeaseSucceedsWithoutRewriting(t *testing.T) {
	d := openBrowserLeaseTestDB(t)
	store := d.BrowserLeases()
	task, err := d.CreateTask("lease close after failure", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	lease, err := store.Acquire(BrowserLease{TaskID: task.ID, Engine: "obscura-cdp", Owner: "worker-a", ProfilePath: "profiles/task/main"})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	if err := store.SetStatus(lease.ID, BrowserLeaseStatusFailed, "engine died three times"); err != nil {
		t.Fatalf("set status: %v", err)
	}
	if err := store.Release(lease.ID, "worker-a"); err != nil {
		t.Fatalf("release after failure must succeed: %v", err)
	}
	read, err := store.Recover(lease.ID, "worker-a")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if read.Status != BrowserLeaseStatusReleased {
		t.Fatalf("status = %q, want released: close records that the session ended", read.Status)
	}
	var detail string
	if err := d.QueryRow(`SELECT last_detail FROM browser_leases WHERE id=$1`, lease.ID).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(detail, "released after failed") || !strings.Contains(detail, "engine died three times") {
		t.Fatalf("the failure record was lost: %q", detail)
	}
	// A non-owner is still refused.
	if err := store.Release(lease.ID, "worker-b"); err == nil {
		t.Fatal("a non-owner must not release")
	}
}
