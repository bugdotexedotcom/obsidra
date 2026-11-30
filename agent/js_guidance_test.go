package agent

import (
	"strings"
	"testing"
)

func TestWorkerAndPlannerPromptsRequireJSPipeline(t *testing.T) {
	for name, system := range map[string]string{
		"worker":  workerSystem("", "", "/data", "/run"),
		"planner": plannerSystem("goal", "/data", "/data"),
	} {
		if !strings.Contains(system, "JS pipeline") || !strings.Contains(system, "js_pipeline") {
			t.Fatalf("%s prompt lacks JS pipeline guidance", name)
		}
	}
}
