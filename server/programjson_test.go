package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// PostgreSQL rejects \u0000 inside a jsonb value ("unsupported Unicode escape
// sequence"), which silently dropped history events for programs whose scope
// text carries a NUL byte. The encoder must never emit it.
func TestProgramJSONStripsNulEscapes(t *testing.T) {
	raw := programJSON(map[string]any{
		"identifier":  "api\x00.example.com",
		"instruction": "line1\x00line2",
		"nested":      []string{"ok", "bad\x00"},
	})
	if raw == nil {
		t.Fatal("programJSON returned nil")
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("payload is not valid JSON: %v", err)
	}
	if strings.Contains(string(raw), `\u0000`) {
		t.Fatalf("payload still contains a NUL escape: %s", raw)
	}
	if got := decoded["identifier"]; got != "api.example.com" {
		t.Errorf("identifier = %q, want the NUL removed", got)
	}
}
