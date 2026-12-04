package agent

import (
	"strings"
	"testing"
)

func TestHumanNamingGuidanceInPromptAssembly(t *testing.T) {
	if !strings.Contains(humanNamingGuidance, "Daniel Brooks") ||
		!strings.Contains(humanNamingGuidance, "avatar.png") ||
		!strings.Contains(humanNamingGuidance, "ws-probe") {
		t.Fatalf("human naming guidance missing required ordinary-name rules: %q", humanNamingGuidance)
	}
	for _, p := range []string{
		workerSystem("127.0.0.1:8788", "/tmp/ca.pem", t.TempDir(), t.TempDir()),
		mainAgentSystem("test goal", t.TempDir(), t.TempDir()),
	} {
		if !strings.Contains(p, "Natural Human Naming & Low-Noise Hygiene") {
			t.Fatal("human naming guidance not wired into assembled prompt")
		}
	}
	if !strings.Contains(plannerSystem("g", t.TempDir(), t.TempDir()), "Natural Human Naming & Low-Noise Hygiene") {
		t.Fatal("human naming guidance not wired into planner prompt")
	}
}
