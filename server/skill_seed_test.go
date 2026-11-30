package server

import (
	"testing"

	"obsidra-sdk/skill"
)

// TestSkillsEnabledNowhere: the default seed must target exactly the skills no agent can
// invoke, and leave the ones already reachable alone.
func TestSkillsEnabledNowhere(t *testing.T) {
	reg := skill.NewRegistry(
		skill.Skill{Name: "enabled-one"},
		skill.Skill{Name: "enabled-two"},
		skill.Skill{Name: "orphan"},
	)
	got := skillsEnabledNowhere(reg, map[string]bool{"enabled-one": true, "enabled-two": true})
	if len(got) != 1 || got[0] != "orphan" {
		t.Fatalf("missing skills = %v, want [orphan]", got)
	}
	if none := skillsEnabledNowhere(nil, map[string]bool{}); none != nil {
		t.Fatalf("nil registry should yield nil, got %v", none)
	}
}
