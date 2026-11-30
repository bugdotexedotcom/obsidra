package server

import (
	"testing"

	"obsidra/programs"
)

func TestHackenProofEnrichmentDoesNotErasePolicy(t *testing.T) {
	source := &hackenProofSource{info: map[string]hackenProofProgramInfo{
		"empty-policy": {Title: "Program title", ProgramRules: ""},
	}}
	snap := programs.Snapshot{
		Platform: programs.PlatformHackenProof,
		Handle:   "empty-policy",
		Name:     "Old name",
		Policy:   "Keep the last non-empty policy",
	}
	if err := source.EnrichSnapshot(&snap); err != nil {
		t.Fatal(err)
	}
	if snap.Name != "Program title" {
		t.Errorf("name = %q, want the new title", snap.Name)
	}
	if snap.Policy != "Keep the last non-empty policy" {
		t.Errorf("policy = %q, want the previous non-empty policy preserved", snap.Policy)
	}
}
