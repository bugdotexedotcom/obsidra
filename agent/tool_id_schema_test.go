package agent

import (
	"encoding/json"
	"testing"

	actool "obsidra-sdk/tool"
)

// TestIDAndStepIDSchemasAcceptNumericStrings: models send ids as JSON strings
// ({"id":"9401"}, step_ids ["1","2"]); the handlers parse them with pid/pidList,
// so the schema must accept both forms instead of failing before the handler.
func TestIDAndStepIDSchemasAcceptNumericStrings(t *testing.T) {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":       idp("node id"),
			"step_ids": map[string]any{"type": "array", "items": map[string]any{"type": []any{"integer", "string"}}},
		},
		"required": []any{"id"},
	}
	for _, raw := range []string{`{"id":9401}`, `{"id":"9401"}`, `{"id":"9401","step_ids":[3,"4"]}`} {
		if err := actool.ValidateInput(schema, json.RawMessage(raw)); err != nil {
			t.Errorf("schema rejected %s: %v", raw, err)
		}
	}
	if err := actool.ValidateInput(schema, json.RawMessage(`{"id":true}`)); err == nil {
		t.Error("schema accepted a boolean id")
	}
}
