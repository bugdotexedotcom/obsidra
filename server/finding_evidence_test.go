package server

import (
	"encoding/json"
	"testing"

	"obsidra/db"
)

func TestFindingEvidenceTextUnwrapsEnvelope(t *testing.T) {
	payload := json.RawMessage(`{"vulnclass":"ssrf","severity":"high","summary":"s","evidence":{"by":"work#3","poc":"Request: GET /x -> 200\nProof"}}`)
	n := &db.Node{ID: 7, Payload: payload}
	if got := findingDTO(n).Evidence; got != "Request: GET /x -> 200\nProof" {
		t.Fatalf("evidence = %q", got)
	}
	// Plain string evidence passes through, and malformed JSON does not panic.
	if got := findingEvidenceText(json.RawMessage(`"plain proof"`)); got != "plain proof" {
		t.Fatalf("plain = %q", got)
	}
	if got := findingEvidenceText(json.RawMessage(`not-json`)); got != "not-json" {
		t.Fatalf("raw = %q", got)
	}
}
