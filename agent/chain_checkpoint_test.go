package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

func TestChainCheckpointValidationAndContinuationRendering(t *testing.T) {
	bad := ChainCheckpoint{ProvenRungs: nil, NextHop: ""}
	if err := bad.Validate(); err == nil {
		t.Fatal("empty ChainCheckpoint must fail validation")
	}

	cp := ChainCheckpoint{
		IntentID:    42,
		ProvenRungs: []string{"Rung 1: open redirect on /auth/callback?next=", "Rung 2: OAuth state omitted on /oauth/authorize"},
		TrafficIDs:  []string{"ex-101", "ex-102"},
		LiveState:   "attacker_acct=a1, victim_acct=v1",
		NextHop:     "Chain /oauth/authorize -> /auth/callback?next=https://oob.host to capture authorization code",
		RuledOut:    []string{"CORS wildcard rejected on /oauth/token"},
	}
	if err := cp.Validate(); err != nil {
		t.Fatalf("valid checkpoint rejected: %v", err)
	}

	raw, _ := json.Marshal(map[string]any{
		"subtype":    FactSubtypeChainCheckpoint,
		"checkpoint": cp,
		"summary":    cp.CompactSummary(),
	})
	node := &db.Node{ID: 777, Kind: db.KindFact, Payload: raw}
	parsed, ok := ParseChainCheckpointNode(node)
	if !ok || parsed.IntentID != 42 || len(parsed.ProvenRungs) != 2 || len(parsed.TrafficIDs) != 2 {
		t.Fatalf("ParseChainCheckpointNode = (%+v, %v), want full roundtrip", parsed, ok)
	}

	block := RenderChainCheckpointBlock(node.ID, parsed)
	for _, want := range []string{
		"Chain continuation checkpoint #777",
		"Rung 1: open redirect",
		"ex-101",
		"attacker_acct=a1",
		"capture authorization code",
		"CORS wildcard rejected",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("continuation block missing %q:\n%s", want, block)
		}
	}
}
