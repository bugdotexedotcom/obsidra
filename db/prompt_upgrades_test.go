package db

import "testing"

// TestUpgradeGoalsPromptIfSystemDefault: a system-seeded goals prompt is refreshed to the
// new contract; an operator-edited prompt is preserved.
func TestUpgradeGoalsPromptIfSystemDefault(t *testing.T) {
	d := reviewDB(t)
	var agentID int64
	if err := d.QueryRow(`INSERT INTO agents (key,name,role,builtin) VALUES ('goals','Goal Breakdown','goals',true) ON CONFLICT (key) DO UPDATE SET name=EXCLUDED.name RETURNING id`).Scan(&agentID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM agent_prompts WHERE agent_id=$1`, agentID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO agent_prompts (agent_id,version,template_text,updated_by) VALUES ($1,1,'old system goals prompt: executable spec but no area rules','system')`, agentID); err != nil {
		t.Fatal(err)
	}
	changed, err := d.UpgradeGoalsPromptIfSystemDefault("new prompt: 1-3 area goals, executable spec")
	if err != nil || !changed {
		t.Fatalf("upgrade changed=%v err=%v, want true", changed, err)
	}
	var text string
	if err := d.QueryRow(`SELECT template_text FROM agent_prompts WHERE agent_id=$1`, agentID).Scan(&text); err != nil {
		t.Fatal(err)
	}
	if text != "new prompt: 1-3 area goals, executable spec" {
		t.Fatalf("prompt = %q", text)
	}
	// Operator edit must survive a later upgrade.
	if _, err := d.Exec(`UPDATE agent_prompts SET template_text='operator custom', updated_by='operator' WHERE agent_id=$1`, agentID); err != nil {
		t.Fatal(err)
	}
	changed, err = d.UpgradeGoalsPromptIfSystemDefault("another new prompt: 1-3 area goals")
	if err != nil || changed {
		t.Fatalf("operator prompt changed=%v err=%v, want false", changed, err)
	}
}
