package agent

import (
	"strconv"
	"strings"
	"testing"

	"obsidra-sdk/compaction"
	"obsidra-sdk/llm"
)

func TestCompactionWindowInfers1MForLongContextModelsWhenUnset(t *testing.T) {
	for _, model := range []string{
		"~deepseek/deepseek-flash-latest",
		"deepseek/deepseek-v4.1-flash-1017",
		"deepseek-v4-flash",
		"claude-opus-4-8",
		"claude-opus-5",
		"google/gemini-2.5-flash",
	} {
		cfg := Config{Model: model, ContextWindowK: 0}
		if got := cfg.CompactionWindow(); got != 1_000_000 {
			t.Fatalf("CompactionWindow(model=%q, ContextWindowK=0) = %d, want 1000000", model, got)
		}
	}
	// Unknown model with ContextWindowK=0 keeps the 200K fallback.
	if got := (Config{Model: "custom-small-model", ContextWindowK: 0}).CompactionWindow(); got != 200_000 {
		t.Fatalf("CompactionWindow(unknown, 0) = %d, want 200000", got)
	}
	// Explicit user ContextWindowK still wins.
	if got := (Config{Model: "~deepseek/deepseek-flash-latest", ContextWindowK: 256}).CompactionWindow(); got != 256_000 {
		t.Fatalf("CompactionWindow(explicit 256K) = %d, want 256000", got)
	}
}

func TestCompactionConfigPreserves30RungToolResultsBelow85PctWindow(t *testing.T) {
	cfg := compactionConfig(1_000_000)
	if cfg.MicroKeepRecent < 32 {
		t.Fatalf("MicroKeepRecent = %d, want >= 32 so multi-rung tool outputs survive", cfg.MicroKeepRecent)
	}
	if cfg.KeepRecent < 24 {
		t.Fatalf("KeepRecent = %d, want >= 24", cfg.KeepRecent)
	}
	if cfg.MicroThresholdPct != 85 {
		t.Fatalf("MicroThresholdPct = %d, want 85 (BB Arena 85%% compaction threshold)", cfg.MicroThresholdPct)
	}
	c := compaction.New(*cfg, nil)
	// At 250K tokens (above the old 108K threshold, well below 85% of 980K = 833K),
	// Pre must not clear any of 30 Bash tool results.
	var msgs []llm.Message
	for i := 0; i < 30; i++ {
		id := "call_" + strconv.Itoa(i)
		msgs = append(msgs,
			llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: id, Name: "Bash", Input: []byte(`{"command":"curl -i https://target/step"}`)}}},
			llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText(id, "HTTP/1.1 200 OK\nX-Rung-Token: tok_"+strconv.Itoa(i), false)}},
		)
	}
	out := c.Pre(t.Context(), msgs, 250_000)
	for i, m := range out {
		for _, b := range m.Content {
			if b.Type == llm.BlockToolResult {
				for _, cb := range b.Content {
					if strings.Contains(cb.Text, "cleared") {
						t.Fatalf("tool result at msg %d was prematurely cleared at 250K tokens: %q", i, cb.Text)
					}
				}
			}
		}
	}
}

func TestWorkerSystemEnforcesFourRungChainAndSurgicalProbing(t *testing.T) {
	sys := workerSystem("127.0.0.1:8788", "/ca.pem", "/data", "/data/tasks/1/i2")
	for _, want := range []string{
		"Rung 1 (First break)",
		"Rung 2 (Use what you got)",
		"Rung 3 (Go deeper)",
		"Rung 4 (Complete the chain)",
		"Do not stop at Rung 1",
		"1 request -> read -> reason -> decide",
		"decoy",
	} {
		if !strings.Contains(sys, want) {
			t.Fatalf("workerSystem missing 4-rung / surgical-probing guidance %q", want)
		}
	}
}
