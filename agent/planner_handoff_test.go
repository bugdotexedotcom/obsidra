package agent

import (
	"strings"
	"testing"
)

// TestRenderPlannerHandoff: a handoff is framed as the model's own note to
// verify, and an absent one contributes nothing.
func TestRenderPlannerHandoff(t *testing.T) {
	if got := renderPlannerHandoff("  "); got != "" {
		t.Fatalf("blank handoff rendered %q", got)
	}
	got := renderPlannerHandoff("probe the export endpoint next")
	if !strings.Contains(got, "export endpoint") || !strings.Contains(got, "verify before trusting") {
		t.Fatalf("handoff block = %q", got)
	}
}
