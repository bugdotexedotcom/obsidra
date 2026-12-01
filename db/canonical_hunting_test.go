package db

import (
	"strings"
	"testing"
)

func TestDeriveCanonicalInputsFromEndpoint(t *testing.T) {
	rawURL := "https://api.example.com/v2/orgs/{uuid}/invoices/{id}"
	params := []map[string]any{
		{"name": "include_items", "location": "query"},
		{"name": "amount", "location": "json"},
		{"name": "recipient.account_id", "location": "json"},
		{"name": "csrf_token", "location": "form"},
	}
	authority, pathTpl, inputs := DeriveCanonicalRouteAndInputs(rawURL, "POST", params)
	if authority != "api.example.com" {
		t.Fatalf("authority = %q, want api.example.com", authority)
	}
	if pathTpl != "/v2/orgs/{uuid}/invoices/{id}" {
		t.Fatalf("pathTpl = %q, want /v2/orgs/{uuid}/invoices/{id}", pathTpl)
	}
	byKey := map[string]CanonicalInput{}
	for _, in := range inputs {
		byKey[in.Location+":"+in.ParamName] = in
	}
	if p0, ok := byKey["path:orgs.{uuid}"]; !ok || !p0.IsObjectID || p0.InferredType != "uuid" {
		t.Fatalf("missing or wrong orgs.{uuid} path input: %+v (all=%+v)", p0, inputs)
	}
	if p1, ok := byKey["path:invoices.{id}"]; !ok || !p1.IsObjectID || p1.InferredType != "int" {
		t.Fatalf("missing or wrong invoices.{id} path input: %+v (all=%+v)", p1, inputs)
	}
	if j1, ok := byKey["json_path:recipient.account_id"]; !ok || !j1.IsObjectID {
		t.Fatalf("missing or non-object-id json_path:recipient.account_id: %+v", j1)
	}
	if f1, ok := byKey["form:csrf_token"]; !ok || !f1.IsStateToken {
		t.Fatalf("missing or non-state-token form:csrf_token: %+v", f1)
	}
}

func TestPlanAuthMatrixCellsForRoute(t *testing.T) {
	route := CanonicalRoute{ID: 10, TaskID: 1, Authority: "api.example.com", Method: "GET", PathTemplate: "/v2/invoices/{id}"}
	ownerID := int64(101)
	obj := &ObservedObject{
		ID:               55,
		TaskID:           1,
		ObjectType:       "invoices",
		ObjectIdentifier: "9001",
		OwnerPrincipalID: &ownerID,
		TenantLabel:      "tenant_alpha",
	}
	principals := []TestPrincipal{
		{ID: 101, TaskID: 1, TenantLabel: "tenant_alpha", RoleLabel: "member", PrivilegeRank: 10, SessionStatus: "active"},
		{ID: 102, TaskID: 1, TenantLabel: "tenant_alpha", RoleLabel: "member", PrivilegeRank: 10, SessionStatus: "active"},
		{ID: 103, TaskID: 1, TenantLabel: "tenant_beta", RoleLabel: "member", PrivilegeRank: 10, SessionStatus: "active"},
		{ID: 104, TaskID: 1, TenantLabel: "tenant_alpha", RoleLabel: "guest", PrivilegeRank: 5, SessionStatus: "active"},
		{ID: 105, TaskID: 1, TenantLabel: "tenant_alpha", RoleLabel: "admin", PrivilegeRank: 50, SessionStatus: "active"},
	}

	cells := PlanAuthMatrixCells(route, obj, principals)
	relations := map[string]bool{}
	for _, c := range cells {
		relations[c.Relation] = true
	}
	for _, want := range []string{"owner", "same_tenant_peer", "cross_tenant", "lower_role", "higher_role", "unauthenticated"} {
		if !relations[want] {
			t.Fatalf("planned matrix cells missing relation %q: got %+v", want, cells)
		}
	}
}

func TestEvaluateDifferentialVerdictDistinguishesBypassFromSoft404AndEnforced(t *testing.T) {
	baselineBody := []byte(`{"id":9001,"owner_email":"victim@alpha.example","ssn_last4":"4829","total_usd":1450.00}`)
	negControlBody := []byte(`{"error":"not_found","message":"invoice does not exist"}`)

	// Case 1: Hard 403 -> enforced
	if res := EvaluateDifferentialVerdict(200, baselineBody, 404, negControlBody, 403, []byte(`{"error":"forbidden"}`)); res.Verdict != "enforced" {
		t.Fatalf("403 probe verdict = %+v, want enforced", res)
	}

	// Case 2: Soft-404 (HTTP 200 returning the negative-control error body) -> enforced, NOT a false-positive bypass
	if res := EvaluateDifferentialVerdict(200, baselineBody, 200, negControlBody, 200, negControlBody); res.Verdict != "enforced" {
		t.Fatalf("soft-404 probe verdict = %+v, want enforced", res)
	}

	// Case 3: True cross-tenant/peer leak (HTTP 200 returning victim's private fields absent from negative control) -> anomaly_candidate
	leakRes := EvaluateDifferentialVerdict(200, baselineBody, 404, negControlBody, 200, baselineBody)
	if leakRes.Verdict != "anomaly_candidate" || leakRes.SimilarityScore < 0.8 || len(leakRes.MatchedCanaryKeys) == 0 {
		t.Fatalf("true leak probe verdict = %+v, want anomaly_candidate with high similarity and matched canary keys", leakRes)
	}

	// Case 4: Rate-limit / WAF 429 -> blocked_env
	if res := EvaluateDifferentialVerdict(200, baselineBody, 404, negControlBody, 429, []byte(`rate limited`)); res.Verdict != "blocked_env" {
		t.Fatalf("429 probe verdict = %+v, want blocked_env", res)
	}
}

func TestBuildFindingStatusChangeSnapshotEmitsOnlyOnActualStatusTransition(t *testing.T) {
	if _, ok := buildFindingStatusChangeSnapshot(42, 1955, "idor", "Cross-tenant invoice", "high", "summary", []int64{10}, "pending", "pending"); ok {
		t.Fatal("same status transition (pending -> pending) must not emit a status-change notification snapshot")
	}
	snap, ok := buildFindingStatusChangeSnapshot(42, 1955, "idor", "Cross-tenant invoice", "high", "summary", []int64{10}, "pending", "confirmed")
	if !ok {
		t.Fatal("pending -> confirmed triage transition must emit a status-change notification snapshot")
	}
	if snap.FindingID != 42 || snap.TaskID != 1955 || snap.FromStatus != "pending" || snap.ToStatus != "confirmed" {
		t.Fatalf("unexpected notification snapshot: %+v", snap)
	}
}

func TestDeriveCanonicalInputsCleansInvalidUTF8AndNullByteFuzzPaths(t *testing.T) {
	_, pathTpl, inputs := DeriveCanonicalRouteAndInputs(
		"https://api.example.com/wp-config.php%00.txt?file=..%c0%afetc%00",
		"GET",
		[]map[string]any{{"name": "bad\x00key\xc0\xaf", "location": "json"}},
	)
	if strings.Contains(pathTpl, "\x00") {
		t.Fatalf("pathTpl still contains NUL byte: %q", pathTpl)
	}
	for _, in := range inputs {
		if strings.Contains(in.ParamName, "\x00") {
			t.Fatalf("input ParamName still contains NUL byte: %+v", in)
		}
	}
}
