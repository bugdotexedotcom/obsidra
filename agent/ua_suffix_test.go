package agent

import (
	"strings"
	"testing"
)

func TestUASuffixAppliedToBashAndFetch(t *testing.T) {
	env := withUASuffix(proxyEnv("http://127.0.0.1:8788", "/tmp/ca.pem"), "(h1)")
	var ua, ob, sfx string
	for _, kv := range env {
		if strings.HasPrefix(kv, "UA=") {
			ua = kv
		}
		if strings.HasPrefix(kv, "OBSIDRA_USER_AGENT=") {
			ob = kv
		}
		if strings.HasPrefix(kv, "OBSIDRA_USER_AGENT_SUFFIX=") {
			sfx = strings.TrimPrefix(kv, "OBSIDRA_USER_AGENT_SUFFIX=")
		}
	}
	if !strings.HasSuffix(ua, " (h1)") || !strings.HasSuffix(ob, " (h1)") {
		t.Fatalf("UA suffix missing: UA=%q OBSIDRA_USER_AGENT=%q", ua, ob)
	}
	if sfx != "(h1)" {
		t.Fatalf("OBSIDRA_USER_AGENT_SUFFIX=%q, want (h1)", sfx)
	}
	got := suffixUserAgents([]string{"Mozilla/5.0 A", "Mozilla/5.0 B"}, "(h1)")
	if len(got) != 2 || got[0] != "Mozilla/5.0 A (h1)" || got[1] != "Mozilla/5.0 B (h1)" {
		t.Fatalf("fetch UA pool not suffixed: %v", got)
	}
	if withUASuffix(env, "") == nil {
		t.Fatal("empty suffix must be a no-op")
	}
}
