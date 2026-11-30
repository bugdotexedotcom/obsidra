package db

import (
	"context"
	"testing"
)

// Real captured responses from the live target.
func apimChallengeHeaders() map[string][]string {
	return map[string][]string{"Www-Authenticate": {`AzureApiManagementKey realm="https://apim-api-cert-eus2-001.azure-api.net/logs",name="Ocp-Apim-Subscription-Key",type="header"`}}
}

func TestClassifySurfaceAccessRealResponses(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		headers map[string][]string
		body    string
		want    string
	}{
		{"apim missing key", 401, apimChallengeHeaders(), `{ "statusCode": 401, "message": "Access denied due to missing subscription key..." }`, AccessGatedKey},
		{"plain auth challenge", 401, map[string][]string{"Www-Authenticate": {`Basic realm="x"`}}, ``, AccessGatedAuth},
		{"policy forbidden", 403, nil, `{ "statusCode": 403, "message": "Forbidden" }`, AccessForbidden},
		{"custom domain 404", 404, nil, `<!DOCTYPE HTML PUBLIC "..."><title>404 Not Found</title>`, AccessNotRouted},
		{"ok", 200, nil, `{"ok":true}`, AccessReachable},
		{"server error", 502, nil, `bad gateway`, AccessError},
	}
	for _, c := range cases {
		got, _ := ClassifySurfaceAccess(c.status, c.headers, []byte(c.body))
		if got != c.want {
			t.Fatalf("%s: state = %q, want %q", c.name, got, c.want)
		}
	}
	if _, challenge := ClassifySurfaceAccess(401, apimChallengeHeaders(), nil); challenge == "" {
		t.Fatal("apim challenge text must be preserved for a later run")
	}
}

// TestRecordSurfaceAccessTransitions: the ledger keeps the latest state, reports only
// real transitions, and preserves the challenge evidence.
func TestRecordSurfaceAccessTransitions(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("access-ledger", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	ctx := context.Background()
	state, changed, prev, err := as.RecordSurfaceAccess(ctx, task.ID, "apim-api-cert-eus2-001.azure-api.net", "/mfa", 403, nil, []byte(`{ "statusCode": 403, "message": "Forbidden" }`))
	if err != nil || state != AccessForbidden || !changed || prev != "" {
		t.Fatalf("first record = %q changed=%v prev=%q err=%v", state, changed, prev, err)
	}
	state, changed, prev, err = as.RecordSurfaceAccess(ctx, task.ID, "apim-api-cert-eus2-001.azure-api.net", "/mfa", 403, nil, []byte(`{ "statusCode": 403, "message": "Forbidden" }`))
	if err != nil || state != AccessForbidden || changed || prev != AccessForbidden {
		t.Fatalf("repeat record = %q changed=%v prev=%q", state, changed, prev)
	}
	// The target later starts demanding a subscription key: that is a transition.
	state, changed, prev, err = as.RecordSurfaceAccess(ctx, task.ID, "apim-api-cert-eus2-001.azure-api.net", "/mfa", 401, apimChallengeHeaders(), []byte(`{"message":"Access denied due to missing subscription key"}`))
	if err != nil || state != AccessGatedKey || !changed || prev != AccessForbidden {
		t.Fatalf("transition = %q changed=%v prev=%q", state, changed, prev)
	}
	var challenge string
	if err := d.QueryRow(`SELECT challenge FROM surface_access_state WHERE task_id=$1 AND host=$2 AND path=$3`,
		task.ID, "apim-api-cert-eus2-001.azure-api.net", "/mfa").Scan(&challenge); err != nil {
		t.Fatal(err)
	}
	if challenge == "" {
		t.Fatal("challenge evidence was not persisted")
	}
}

// TestSurfaceAccessDigestOrdersWorstFirst: the planner digest must show gated/forbidden
// surfaces before reachable ones and cap its size.
func TestSurfaceAccessDigestOrdersWorstFirst(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("access-digest", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	ctx := context.Background()
	mk := func(host, path string, status int, headers map[string][]string, body string) {
		if _, _, _, err := as.RecordSurfaceAccess(ctx, task.ID, host, path, status, headers, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	mk("app.example.test", "/ok", 200, nil, `{}`)
	mk("gateway.example.test", "/not-routed", 404, nil, `not found`)
	mk("gateway.example.test", "/forbidden", 403, nil, `{ "statusCode": 403 }`)
	mk("gateway.example.test", "/mfa", 401, apimChallengeHeaders(), `missing subscription key`)
	rows, total, err := as.SurfaceAccessDigest(task.ID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if total != 4 {
		t.Fatalf("total = %d, want 4", total)
	}
	if len(rows) != 2 || rows[0].State != AccessGatedKey || rows[1].State != AccessForbidden {
		t.Fatalf("digest order = %+v, want gated_subscription then forbidden_policy", rows)
	}
}

// TestSurfaceVerdictLedger: verdicts are upserted idempotently, transitions are
// reported, invalid verdicts rejected, and the digest shows closed surfaces first.
func TestSurfaceVerdictLedger(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("verdicts", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	prev, changed, err := as.SetSurfaceVerdict(task.ID, "cert-api.portal.example.test/mfa", VerdictOutOfBudget, "tried, no key")
	if err != nil || prev != "" || !changed {
		t.Fatalf("first verdict prev=%q changed=%v err=%v", prev, changed, err)
	}
	prev, changed, err = as.SetSurfaceVerdict(task.ID, "cert-api.portal.example.test/mfa", VerdictOutOfBudget, "tried, no key")
	if err != nil || prev != VerdictOutOfBudget || changed {
		t.Fatalf("repeat verdict prev=%q changed=%v", prev, changed)
	}
	prev, changed, err = as.SetSurfaceVerdict(task.ID, "www-cert.example.test/paynow", VerdictVerified, "2 findings")
	if err != nil || prev != "" || !changed {
		t.Fatalf("second surface prev=%q changed=%v err=%v", prev, changed, err)
	}
	if _, _, err := as.SetSurfaceVerdict(task.ID, "x", "bogus", ""); err == nil {
		t.Fatal("invalid verdict must be rejected")
	}
	rows, total, err := as.SurfaceVerdictDigest(task.ID, 10)
	if err != nil || total != 2 || len(rows) != 2 {
		t.Fatalf("digest total=%d rows=%d err=%v", total, len(rows), err)
	}
	if rows[0].Verdict != VerdictVerified {
		t.Fatalf("digest order = %+v, verified should lead", rows)
	}
}
