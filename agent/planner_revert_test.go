package agent

import (
	"strings"
	"testing"
)

// TestPlannerSurfaceHasNoChainGuideOrForcedSkillLoad pins the reverted planner
// surface: no chain-guide tool, no code-owned chain guidance in the system prompt,
// and the worker no longer gets it either. The data-conditional observation rule is gone too.
func TestPlannerSurfaceHasNoChainGuideOrForcedSkillLoad(t *testing.T) {
	planner := NewToolSet(nil, "planner")
	if tool := findTool(planner.PlannerTools(), "attack_chain_guide"); tool != nil {
		t.Fatal("planner still advertises attack_chain_guide")
	}
	sys := plannerSystem("goal", "/data", "/work")
	for _, banned := range []string{"attack_chain_guide", "Planning with attack chains", "Observation rule"} {
		if strings.Contains(sys, banned) {
			t.Fatalf("planner system prompt still contains %q", banned)
		}
	}
}
