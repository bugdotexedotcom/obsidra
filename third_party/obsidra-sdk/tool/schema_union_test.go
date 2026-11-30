package tool

import (
	"encoding/json"
	"testing"
)

// TestValidateInputAcceptsNumericStringsForIdishFields: models routinely send
// {"id":"9401"} for an integer id (and step_ids as ["1","2"]); the handler parses
// numeric strings itself, so schema validation must not reject them. This is the
// "invalid tool input: id: expected integer" error seen 7 times in one run.
func TestValidateInputAcceptsNumericStringsForIdishFields(t *testing.T) {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":   map[string]any{"type": []any{"integer", "string"}},
			"step_ids": map[string]any{
				"type":  "array",
				"items": map[string]any{"type": []any{"integer", "string"}},
			},
		},
		"required": []any{"id"},
	}
	ok := []string{`{"id":9401}`, `{"id":"9401"}`, `{"id":"9401","step_ids":[1,"2"]}`}
	for _, raw := range ok {
		if err := ValidateInput(schema, json.RawMessage(raw)); err != nil {
			t.Errorf("ValidateInput(%s) = %v, want nil", raw, err)
		}
	}
	// A non-numeric string is structurally valid for a union id field; the tool
	// handler's own parser rejects it (pid() returns 0), so it is not a schema error.
	bad := []string{`{"id":true}`, `{"step_ids":[true]}`}
	for _, raw := range bad {
		if err := ValidateInput(schema, json.RawMessage(raw)); err == nil {
			t.Errorf("ValidateInput(%s) = nil, want an error", raw)
		}
	}
}
