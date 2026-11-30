package server

import (
	"log"
	"strings"
)

// removeAttackChainGuideResidue finishes the removal for an existing database: the tool
// row is deleted, and the worker prompt loses the guide paragraph if it is still the
// seeded wording. It is a one-shot migration guarded by a settings flag; operator edits
// elsewhere in the prompt are preserved (only the guide paragraph is cut).
func (s *Server) removeAttackChainGuideResidue() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "remove_attack_chain_guide_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	pg := s.m.pg
	if _, err := pg.Exec(`DELETE FROM tools WHERE key='attack_chain_guide'`); err != nil {
		log.Printf("[agent] removing the attack_chain_guide tool row: %v", err)
	}
	if a, err := pg.GetAgentByKey("worker"); err == nil && a != nil {
		if cur, err := pg.CurrentPrompt(a.ID); err == nil && strings.Contains(cur, "attack_chain_guide") {
			if next := stripGuideParagraph(cur); next != cur {
				if _, err := pg.SavePrompt(a.ID, next, "removed the attack-chain guide paragraph", "system"); err != nil {
					log.Printf("[agent] removing the attack-chain guide from the worker prompt: %v", err)
				} else {
					log.Printf("[agent] removed the attack-chain guide paragraph from the worker prompt")
				}
			}
		}
	}
	_ = pg.SetSetting(flag, "true")
}

// stripGuideParagraph removes the single "Skill first, guide as the proof bar" paragraph.
func stripGuideParagraph(prompt string) string {
	start := strings.Index(prompt, "**Skill first, guide as the proof bar**")
	if start < 0 {
		return prompt
	}
	end := strings.Index(prompt[start:], "\n\n")
	if end < 0 {
		return prompt[:start]
	}
	return prompt[:start] + prompt[start+end+2:]
}
