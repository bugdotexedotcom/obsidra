package server

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestJSToolsRegistersFullWorkbench(t *testing.T) {
	s := &Server{}
	tools := s.jsTools()
	want := map[string]bool{
		jsPipelineToolName:     false,
		jsInventoryToolName:    false,
		jsReadToolName:         false,
		jsSearchToolName:       false,
		jsDeepAnalyzeToolName:  false,
		jsDepConfCheckToolName: false,
	}
	for _, tool := range tools {
		name := tool.Name()
		if _, ok := want[name]; ok {
			want[name] = true
		}
		rawSchema, err := json.Marshal(tool.InputSchema())
		if err != nil || len(rawSchema) < 2 {
			t.Fatalf("tool %s produced invalid schema: %v", name, err)
		}
		if strings.TrimSpace(tool.Description()) == "" {
			t.Fatalf("tool %s has empty description", name)
		}
	}
	for name, seen := range want {
		if !seen {
			t.Errorf("expected JS workbench tool %q to be registered in Server.jsTools()", name)
		}
	}
}

func TestDeepREDossierParseDedupAndRedact(t *testing.T) {
	raw := "```json\n" + `{
		"summary": "Handles trade settlement return redirects and admin export.",
		"api_contracts": [
			{"method": "post", "path": "/api/trade/settlement", "params": ["return_to"], "line": 12, "notes": "uses key AIzaSyA12345678901234567890123456789012"},
			{"method": "POST", "path": "/api/trade/settlement", "params": ["return_to"], "line": 12, "notes": "duplicate"}
		],
		"auth_and_logic_flaws": [
			{"kind": "redirect_allowlist", "line": 14, "detail": "Prefix startsWith check on returnPath"},
			{"kind": "redirect_allowlist", "line": 14, "detail": "Prefix startsWith check on returnPath"}
		],
		"test_hypotheses": [
			"Test /trade/account/settlement.. path confusion with secret ghp_123456789012345678901234567890123456",
			"Test /trade/account/settlement.. path confusion with secret ghp_123456789012345678901234567890123456"
		]
	}` + "\n```"

	dossier, err := parseDeepREDossierJSON(raw)
	if err != nil {
		t.Fatalf("parseDeepREDossierJSON failed: %v", err)
	}
	dedupDeepREDossier(dossier)

	if len(dossier.APIContracts) != 1 {
		t.Fatalf("expected 1 deduped API contract, got %d: %+v", len(dossier.APIContracts), dossier.APIContracts)
	}
	if strings.Contains(dossier.APIContracts[0].Notes, "AIzaSyA12345678901234567890123456789012") {
		t.Fatalf("expected raw Google API key to be redacted from API contract notes: %q", dossier.APIContracts[0].Notes)
	}
	if len(dossier.AuthAndLogicFlaws) != 1 {
		t.Fatalf("expected 1 deduped auth/logic flaw, got %d", len(dossier.AuthAndLogicFlaws))
	}
	if len(dossier.TestHypotheses) != 1 {
		t.Fatalf("expected 1 deduped hypothesis, got %d", len(dossier.TestHypotheses))
	}
	if strings.Contains(dossier.TestHypotheses[0], "ghp_123456789012345678901234567890123456") {
		t.Fatalf("expected raw GitHub token to be redacted from hypothesis: %q", dossier.TestHypotheses[0])
	}
}
