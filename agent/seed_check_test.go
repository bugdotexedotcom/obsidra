package agent

import "testing"

func TestBuiltinToolSeedsIncludeLedgerTools(t *testing.T) {
	seeds := BuiltinToolSeeds()
	got := map[string][]string{}
	for _, s := range seeds {
		got[s.Key] = s.Agents
	}
	for key, wantAgents := range map[string]string{
		"record_capability": "planner",
		"upsert_hypothesis": "planner",
		"record_coverage":   "planner",
		"knowledge_lookup":  "planner",
	} {
		agents, ok := got[key]
		if !ok {
			t.Fatalf("seed catalog missing %q", key)
		}
		found := false
		for _, a := range agents {
			if a == wantAgents {
				found = true
			}
		}
		if !found {
			t.Fatalf("%q bound to %v, want %q", key, agents, wantAgents)
		}
	}
}
