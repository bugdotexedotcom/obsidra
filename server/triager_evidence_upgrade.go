package server

import (
	"log"
	"strings"
)

// upgradeTriagerEvidenceWorkflow makes the reviewer able to finish the job the acceptance
// gate demands. Live findings sat in needs_review because accepted requires POE L3+ bound
// evidence, the task's HTTP exchanges were not captured/bound, and the triager neither knew
// about bind_reviewer_evidence nor how to obtain a captured proof. This one-shot upgrade
// binds the reviewer tools and appends the evidence procedure to the seeded prompt.
func (s *Server) upgradeTriagerEvidenceWorkflow() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "triager_evidence_workflow_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	pg := s.m.pg
	if err := pg.AddAgentToToolBinding("triager", []string{"bind_reviewer_evidence", "traffic_search", "traffic_get"}); err != nil {
		log.Printf("[triager] binding evidence tools: %v", err)
	}
	if a, err := pg.GetAgentByKey("triager"); err == nil && a != nil {
		if cur, err := pg.CurrentPrompt(a.ID); err == nil && !strings.Contains(cur, "bind_reviewer_evidence") {
			addition := "\n\n### Bind the proof evidence before accepted\nA finding is accepted only when the host can verify bound evidence (POE L3+). This is how you satisfy it:\n1. get_finding_traffic(finding_id): if a proof/verification binding already exists, read it and use its evidence_version.\n2. If there is no binding: traffic_search(host=<the affected host>, url_contains=<the path/parameter>); traffic_get the candidate exchanges; then bind the ones that genuinely prove the finding with bind_reviewer_evidence(finding_id=<standalone finding id>, traffic_refs=[{traffic_id, role:'proof'}, ...]). Use role 'baseline' for a negative control so the proof reaches L4 when one exists.\n3. If the capture is missing or does not contain the decisive response: reproduce that ONE request through the recording proxy (export HTTP_PROXY=http://127.0.0.1:8788 HTTPS_PROXY=http://127.0.0.1:8788; then curl -i the exact request), run traffic_search again, and bind the new exchange. Reproduce only the decisive path and its control; do not start a new hunt, scan, or broaden scope.\n4. Only then write update_finding_report(..., evidence_version=<read version>, evidence_quotes=[exact lines copied from the bound response]) and set_finding_triage(accepted). If evidence still cannot be bound after one reproduction attempt, use needs_evidence and list exactly what is missing - never accepted without POE L3+."
			if _, err := pg.SavePrompt(a.ID, strings.TrimSpace(cur)+addition, "evidence binding workflow for reviewer acceptance", "system"); err != nil {
				log.Printf("[triager] appending the evidence workflow: %v", err)
				return
			}
			log.Printf("[triager] appended evidence-binding workflow to the triage prompt")
		}
	}
	_ = pg.SetSetting(flag, "true")
}
