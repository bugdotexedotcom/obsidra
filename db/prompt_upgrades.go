package db

import "strings"

// UpgradeGoalsPromptIfSystemDefault replaces the goals-decomposer prompt with the current
// built-in contract, but ONLY when the stored row is still the untouched system seed.
// Agent prompts are DB-editable and seeded first-insert-only, so without this a template
// upgrade reaches new databases but never an existing deployment (the live goals prompt
// kept the old text and a fresh job would decompose with it).
func (d *DB) UpgradeGoalsPromptIfSystemDefault(newTemplate string) (bool, error) {
	if d == nil || strings.TrimSpace(newTemplate) == "" {
		return false, nil
	}
	res, err := d.Exec(`UPDATE agent_prompts
SET template_text=$1, version=version+1, note='system upgrade: executable goal contract', updated_by='system'
WHERE agent_id=(SELECT id FROM agents WHERE key='goals')
  AND updated_by='system'
  AND template_text <> $1
  AND template_text NOT LIKE '%1-3 area goals%'`,
		newTemplate)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
