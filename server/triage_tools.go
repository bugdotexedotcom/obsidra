package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

// toolFindFindingCandidates exposes the global candidate set to the triager.
// It is read-only and intentionally returns same-vulnclass findings only; the
// triager compares endpoint and root cause itself and may never merge across
// endpoints.
func (s *Server) toolFindFindingCandidates() actool.CoreTool {
	return roTool("find_finding_candidates",
		"List global findings of the same vulnclass as this finding, newest first. Use it to compare endpoint and root cause; same endpoint + same class + same root cause may be a duplicate, different endpoint is never a duplicate.",
		objSchema(map[string]any{
			"finding_id": map[string]any{"type": "integer", "description": "standalone finding record id returned by report_finding"},
			"limit":      map[string]any{"type": "integer", "description": "max candidates, default 50"},
		}, "finding_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID int64 `json:"finding_id"`
				Limit     int   `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			if a.FindingID <= 0 {
				return actool.Errorf("finding_id is required"), nil
			}
			f, err := s.m.pg.GetFinding(a.FindingID)
			if err != nil || f == nil {
				return actool.Errorf("finding not found"), nil
			}
			candidates, err := s.m.pg.FindFindingCandidates(f.VulnClass, f.ID, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(candidates))
			for _, c := range candidates {
				evidence := c.Evidence
				if len(evidence) > 4000 {
					evidence = evidence[:4000] + "\n[truncated]"
				}
				out = append(out, map[string]any{
					"finding_id": c.ID, "node_id": c.NodeID, "task_id": c.TaskID,
					"vulnclass": c.VulnClass, "severity": c.Severity, "status": c.Status,
					"name": c.Name, "summary": c.Summary, "evidence": evidence,
					"asset_ids": c.AssetIDs,
				})
			}
			return jsonResult(out)
		})
}

// toolSetFindingTriage is the triager's only write decision. The host validates
// legal status transitions and the accepted-with-report invariant; it does not
// apply any keyword classifier.
func (s *Server) toolSetFindingTriage() actool.CoreTool {
	return wrTool("set_finding_triage",
		"Set the triager verdict for a finding. accepted requires a non-empty detailed report (write it with update_finding_report first); duplicate requires duplicate_of; never merge across endpoints.",
		objSchema(map[string]any{
			"finding_id":            map[string]any{"type": "integer", "description": "standalone finding record id"},
			"status":                map[string]any{"type": "string", "enum": []string{"accepted", "quarantined", "needs_evidence", "needs_review", "duplicate"}},
			"reason":                strParam("why this verdict"),
			"missing_evidence":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "concrete missing proof items for needs_evidence"},
			"duplicate_of":          map[string]any{"type": "integer", "description": "canonical finding id for duplicate"},
			"escalation_hypothesis": strParam("accepted only: one concrete higher-impact chain hypothesis for the planner; required for critical findings to be escalation candidates"),
		}, "finding_id", "status", "reason"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID            int64    `json:"finding_id"`
				Status               string   `json:"status"`
				Reason               string   `json:"reason"`
				MissingEvidence      []string `json:"missing_evidence"`
				DuplicateOf          int64    `json:"duplicate_of"`
				EscalationHypothesis string   `json:"escalation_hypothesis"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			f, err := s.m.pg.GetFinding(a.FindingID)
			if err != nil || f == nil {
				return actool.Errorf("finding not found"), nil
			}
			reason := strings.TrimSpace(a.Reason)
			if reason == "" {
				return actool.Errorf("reason is required"), nil
			}
			var status string
			switch a.Status {
			case "accepted":
				if strings.TrimSpace(f.Report) == "" {
					return actool.Errorf("accepted requires a non-empty report; call update_finding_report first"), nil
				}
				vs, poe, note, err := s.m.pg.FindingVerification(f.ID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if vs != db.VerificationVerified {
					return actool.Errorf(fmt.Sprintf("accepted requires verified evidence (POE L3+ and verbatim proof quotes, or a passing host-executed artifact receipt); current verification=%q poe=%d note=%s. For a finding whose proof is a file, not HTTP traffic (APK/IPA/binary/offline crypto), call record_artifact_receipt(artifact_url inside scope, command reading $ARTIFACT_FILE, expected output) and accept once it verifies.", vs, poe, note)), nil
				}
				if veto := s.coldOwnerAcceptVeto(ctx, f); veto != "" {
					return actool.Errorf(veto), nil
				}
				status = db.FindingConfirmed
			case "quarantined":
				status = db.FindingQuarantined
			case "needs_evidence":
				status = db.FindingNeedsEvidence
				// The checklist is stored in its own column (missing_evidence) instead of
				// being glued onto the reason prose: the UI and the API then read data, not
				// a string format, and the verdict rationale stays a rationale.
			case "needs_review":
				status = db.FindingNeedsReview
			case "duplicate":
				if a.DuplicateOf <= 0 || a.DuplicateOf == f.ID {
					return actool.Errorf("duplicate requires duplicate_of (canonical finding id)"), nil
				}
				canonical, err := s.m.pg.GetFinding(a.DuplicateOf)
				if err != nil || canonical == nil {
					return actool.Errorf("canonical finding not found"), nil
				}
				if canonical.VulnClass != f.VulnClass {
					return actool.Errorf("refusing duplicate across different vulnclasses"), nil
				}
				status = db.FindingDuplicate
				reason += fmt.Sprintf("\n\nDuplicate of finding %d.", a.DuplicateOf)
			default:
				return actool.Errorf("unknown status: " + a.Status), nil
			}
			if _, err := s.m.pg.SetFindingTriageWithEvidence(f.ID, status, reason, a.MissingEvidence, "triager", a.DuplicateOf); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			escalation := ""
			if a.Status == "accepted" {
				hypothesis := strings.TrimSpace(a.EscalationHypothesis)
				severity := strings.ToLower(strings.TrimSpace(f.Severity))
				candidate := severity == "low" || severity == "medium" || severity == "high"
				if severity == "critical" {
					candidate = hypothesis != ""
				}
				if candidate {
					if hypothesis == "" {
						hypothesis = "Find a higher-impact chain from this accepted finding."
					}
					if err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
						FindingID: f.ID, Status: db.EscalationCandidateStatus,
						Hypothesis: hypothesis, FromSeverity: f.Severity,
						Model: "triager", Result: "queued by triage",
					}); err != nil {
						return actool.Errorf("triage saved, but escalation candidate not queued: " + err.Error()), nil
					}
					escalation = "; escalation=candidate"
				}
			}
			return actool.Text(fmt.Sprintf("finding %d triage=%s (db status %s%s)", f.ID, a.Status, status, escalation)), nil
		})
}
