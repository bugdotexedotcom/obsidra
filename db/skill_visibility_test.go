package db

import (
	"testing"
)

// Skill enablement is opt-in per agent, so a skill can exist on disk and be enabled nowhere,
// which makes it unreachable while every listing still shows it. The startup check compares the
// two sides, and this is the query it uses.
func TestSkillsEnabledAnywhere(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	agents, err := d.ListAgents()
	if err != nil || len(agents) == 0 {
		t.Skipf("no agents in this database (%v)", err)
	}
	agentID := agents[0].ID
	skill := "test-visibility-skill"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM agent_skill_visibility WHERE skill_name = $1`, skill) })

	// Start from a clean state for this name.
	if _, err := d.Exec(`DELETE FROM agent_skill_visibility WHERE skill_name = $1`, skill); err != nil {
		t.Fatal(err)
	}
	enabled, err := d.SkillsEnabledAnywhere()
	if err != nil {
		t.Fatal(err)
	}
	if enabled[skill] {
		t.Fatalf("%s reported enabled before it was enabled", skill)
	}
	if err := d.ToggleSkillVisibility(agentID, skill, true); err != nil {
		t.Fatal(err)
	}
	enabled, err = d.SkillsEnabledAnywhere()
	if err != nil {
		t.Fatal(err)
	}
	if !enabled[skill] {
		t.Fatalf("%s not reported enabled after enabling it", skill)
	}
	// Disabling it again must remove it from the set, which is what makes the startup warning
	// fire for a skill nobody enabled.
	if err := d.ToggleSkillVisibility(agentID, skill, false); err != nil {
		t.Fatal(err)
	}
	enabled, err = d.SkillsEnabledAnywhere()
	if err != nil {
		t.Fatal(err)
	}
	if enabled[skill] {
		t.Fatalf("%s still reported enabled after disabling it", skill)
	}
}
