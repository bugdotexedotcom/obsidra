package db

import (
	"strings"
	"testing"
)

func TestClassifyToolStepSeparatesBashAndPaperwork(t *testing.T) {
	cases := []struct {
		tool    string
		summary string
		want    string
	}{
		{"Bash", `Bash {"command": "curl -s https://target.example/api/me"}`, StepBucketAtTarget},
		{"Bash", `Bash {"command": "python3 -c 'import requests; requests.get(\"https://t.example\")'"}`, StepBucketAtTarget},
		{"Bash", `Bash {"command": "jq '.items[]' /tmp/out.json | grep admin"}`, StepBucketAnalysis},
		{"Bash", `Bash {"command": "sleep 15"}`, StepBucketWait},
		{"oob_hits", `oob_hits {"wait_seconds": 30}`, StepBucketWait},
		{"oob_hits", `oob_hits {"after_id": 42}`, StepBucketAnalysis},
		{"traffic_get", `traffic_get {"id": "ex-1"}`, StepBucketAnalysis},
		{"js_read", `js_read {"file_id": 12}`, StepBucketAnalysis},
		{"record_fact", `record_fact {"summary": "saw header"}`, StepBucketPaperwork},
		{"canonical_surface_matrix", `canonical_surface_matrix {}`, StepBucketPaperwork},
		{"list_assets", `list_assets {}`, StepBucketPaperwork},
	}
	for _, tc := range cases {
		if got := ClassifyToolStep(tc.tool, tc.summary); got != tc.want {
			t.Errorf("ClassifyToolStep(%q, %q) = %q, want %q", tc.tool, tc.summary, got, tc.want)
		}
	}
}

func TestTargetLearningAdmissionGateAndDeathConditions(t *testing.T) {
	validFact := TargetLearning{
		TaskID:             10,
		Host:               "app.example.com",
		Kind:               LearningKindFact,
		Line:               "GET /api/v1/export requires X-Trade-Role header (403 without it)",
		EvidenceExchangeID: "ex-100",
		DeathCondition: DeathCondition{
			Method:         "GET",
			PathPrefix:     "/api/v1/export",
			ExpectedStatus: 403,
		},
	}
	if err := ValidateLearningAdmission(validFact); err != nil {
		t.Fatalf("valid fact rejected: %v", err)
	}

	// Must reject opinion without evidence_exchange_id.
	noEv := validFact
	noEv.EvidenceExchangeID = ""
	if err := ValidateLearningAdmission(noEv); err == nil || !strings.Contains(err.Error(), "evidence_exchange_id") {
		t.Fatalf("expected admission refusal without evidence_exchange_id, got: %v", err)
	}

	// Must reject setup_recipe without distinct control_exchange_id.
	recipe := validFact
	recipe.Kind = LearningKindSetupRecipe
	if err := ValidateLearningAdmission(recipe); err == nil || !strings.Contains(err.Error(), "control_exchange_id") {
		t.Fatalf("expected admission refusal for setup_recipe without control_exchange_id, got: %v", err)
	}
	recipe.ControlExchangeID = recipe.EvidenceExchangeID
	if err := ValidateLearningAdmission(recipe); err == nil {
		t.Fatalf("expected refusal when control_exchange_id equals evidence_exchange_id")
	}
	recipe.ControlExchangeID = "ex-101"
	if err := ValidateLearningAdmission(recipe); err != nil {
		t.Fatalf("valid setup_recipe with distinct control rejected: %v", err)
	}

	// Must reject learning without a death_condition.
	noDeath := validFact
	noDeath.DeathCondition = DeathCondition{}
	if err := ValidateLearningAdmission(noDeath); err == nil {
		t.Fatalf("expected admission refusal without death_condition")
	}

	// Must reject multi-line prose.
	multiLine := validFact
	multiLine.Line = "line 1\nline 2"
	if err := ValidateLearningAdmission(multiLine); err == nil {
		t.Fatalf("expected admission refusal for multi-line learning")
	}

	// Evaluate death conditions:
	// 1. Same exchange or different host must NOT expire it.
	if dead, _ := EvaluateDeathCondition(validFact, ObservedExchangeSignal{
		ExchangeID: "ex-100", Host: "app.example.com", Method: "GET", Path: "/api/v1/export", StatusCode: 200,
	}); dead {
		t.Fatalf("originating exchange must not expire its own learning")
	}
	if dead, _ := EvaluateDeathCondition(validFact, ObservedExchangeSignal{
		ExchangeID: "ex-200", Host: "other.example.com", Method: "GET", Path: "/api/v1/export", StatusCode: 200,
	}); dead {
		t.Fatalf("unrelated host must not expire learning")
	}
	// 2. Newer exchange on same host/method/path returning 200 instead of expected 403 MUST expire it.
	dead, reason := EvaluateDeathCondition(validFact, ObservedExchangeSignal{
		ExchangeID: "ex-201", Host: "app.example.com", Method: "GET", Path: "/api/v1/export?fmt=csv", StatusCode: 200,
	})
	if !dead || !strings.Contains(reason, "ex-201") {
		t.Fatalf("expected contradicting exchange ex-201 to expire learning, got dead=%v reason=%q", dead, reason)
	}
}
