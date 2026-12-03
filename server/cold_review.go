package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"obsidra-sdk/llm"
	"obsidra/db"
	"obsidra/jsanalysis"
)

// coldComponentOwnerSystemPrompt is a standalone 1-page prompt for the read-only
// adversarial Component Owner check that runs right before the triager accepts a
// finding. Zero shared history with the worker or triager, and zero tools — it
// structurally cannot edit or rewrite the report.
const coldComponentOwnerSystemPrompt = `You are the Principal Engineer who OWNS the affected application component, reading a security report COLD.
You have ZERO shared context with the researcher or the triager, and you CANNOT edit or rewrite the report.

Your sole job is adversarial engineering scrutiny before acceptance:
1. Could the observed response be intended behavior, a public/non-sensitive resource, a decoy/honeypot, or self-only impact (attacking your own account)?
2. Is there a missing negative control baseline proving that an unauthorized principal actually gained access or effect they should not have?
3. Does the bound HTTP evidence actually prove a broken server-side security boundary, or is it an assumption/overclaim?

Be fair: if the raw evidence genuinely breaks a security boundary with solid proof, return verdict="accept". Otherwise return "intended_behavior", "needs_evidence", or "reject" with exact technical objections.

Return ONLY valid JSON (no markdown fences, no prose outside JSON):
{
  "verdict": "accept | reject | intended_behavior | needs_evidence",
  "confidence": "high | medium | low",
  "summary": "1-2 sentences from the component owner's perspective",
  "objections": ["specific technical defense or missing control"]
}`

// ColdOwnerVerdict is the parsed JSON output from the read-only Component Owner.
type ColdOwnerVerdict struct {
	Verdict    string   `json:"verdict"`
	Confidence string   `json:"confidence"`
	Summary    string   `json:"summary"`
	Objections []string `json:"objections,omitempty"`
}

// coldOwnerAcceptVeto runs a single read-only Cold Component Owner challenge
// before set_finding_triage transitions a finding to accepted. Returns "" to
// allow acceptance, or a concrete veto message telling the triager why the
// component owner rejected it.
//
// Cached per (finding_id, evidence_version) in finding_cold_reviews; fails open
// when no LLM provider is configured (unit tests) or on transient provider errors.
func (s *Server) coldOwnerAcceptVeto(ctx context.Context, f *db.DBFinding) string {
	if s == nil || s.m == nil || s.m.pg == nil || f == nil {
		return ""
	}
	var taskID int64
	if f.TaskID != nil {
		taskID = *f.TaskID
	}
	prov, model, ok := s.providerForTaskBackground(taskID)
	if !ok {
		return ""
	}
	// Check cached verdict for this exact evidence_version so retries don't burn LLM calls.
	if cached, found := s.cachedColdOwnerVerdict(ctx, f.ID, f.EvidenceVersion); found {
		return formatColdOwnerVeto(cached)
	}

	packet := s.buildColdOwnerPacket(ctx, f)
	// Attribute the review lane to its task: a cold-owner call is real spend and
	// must not disappear into the unattributed bucket.
	verdict, err := callColdOwner(analysisLLMContext(ctx, taskID, "cold_owner"), prov, packet)
	if err != nil {
		log.Printf("[cold-owner] finding %d check failed (fail-open): %v", f.ID, err)
		return ""
	}
	verdict.Verdict = normalizeColdOwnerVerdict(verdict.Verdict)
	verdict.Confidence = normalizeColdOwnerConfidence(verdict.Confidence)

	_, _ = s.m.pg.RecordFindingColdReview(ctx, db.FindingColdReview{
		FindingID:  f.ID,
		Role:       db.ColdRoleOwner,
		Verdict:    verdict.Verdict,
		Confidence: verdict.Confidence,
		Summary:    verdict.Summary,
		Details: map[string]any{
			"evidence_version": f.EvidenceVersion,
			"objections":       verdict.Objections,
		},
		Model: model,
	})
	return formatColdOwnerVeto(*verdict)
}

func (s *Server) cachedColdOwnerVerdict(ctx context.Context, findingID, evidenceVersion int64) (ColdOwnerVerdict, bool) {
	items, err := s.m.pg.ListFindingColdReviews(ctx, findingID)
	if err != nil {
		return ColdOwnerVerdict{}, false
	}
	for _, it := range items {
		if it.Role != db.ColdRoleOwner {
			continue
		}
		var evVer int64
		if raw, ok := it.Details["evidence_version"]; ok {
			if fv, ok := raw.(float64); ok {
				evVer = int64(fv)
			}
		}
		if evVer != evidenceVersion {
			return ColdOwnerVerdict{}, false
		}
		var objs []string
		if raw, ok := it.Details["objections"].([]any); ok {
			for _, x := range raw {
				if str, ok := x.(string); ok {
					objs = append(objs, str)
				}
			}
		}
		return ColdOwnerVerdict{
			Verdict:    it.Verdict,
			Confidence: it.Confidence,
			Summary:    it.Summary,
			Objections: objs,
		}, true
	}
	return ColdOwnerVerdict{}, false
}

// formatColdOwnerVeto returns "" when the component owner accepts, or an
// actionable veto string blocking set_finding_triage(accepted).
func formatColdOwnerVeto(v ColdOwnerVerdict) string {
	switch v.Verdict {
	case "accept", "":
		return ""
	case "intended_behavior", "reject", "needs_evidence":
		detail := strings.TrimSpace(v.Summary)
		if len(v.Objections) > 0 {
			detail += " Objections: " + strings.Join(v.Objections, "; ")
		}
		return fmt.Sprintf(
			"cold component-owner veto (%s, confidence=%s): %s — either strengthen proof/control evidence and update_finding_report, or triage as quarantined/needs_evidence instead of accepted.",
			v.Verdict, v.Confidence, detail,
		)
	default:
		return ""
	}
}

func callColdOwner(ctx context.Context, prov llm.Provider, packet string) (*ColdOwnerVerdict, error) {
	callCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	// Zero Tools passed: the cold component owner structurally CANNOT call
	// update_finding_report or mutate finding state.
	msg, _, _, err := prov.Complete(callCtx, llm.CompletionRequest{
		System:    []string{coldComponentOwnerSystemPrompt},
		Messages:  []llm.Message{llm.UserText(packet)},
		MaxTokens: 900,
	})
	if err != nil {
		return nil, err
	}
	return parseColdOwnerJSON(extractLLMMessageText(msg))
}

func parseColdOwnerJSON(raw string) (*ColdOwnerVerdict, error) {
	text := strings.TrimSpace(raw)
	if idx := strings.IndexByte(text, '{'); idx >= 0 {
		text = text[idx:]
	}
	if idx := strings.LastIndexByte(text, '}'); idx >= 0 {
		text = text[:idx+1]
	}
	var v ColdOwnerVerdict
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func (s *Server) buildColdOwnerPacket(ctx context.Context, f *db.DBFinding) string {
	var b strings.Builder
	title := f.Name
	if title == "" {
		title = f.VulnClass
	}
	fmt.Fprintf(&b, "Finding #%d\nTitle: %s\nClass: %s\nSeverity: %s\n", f.ID, title, f.VulnClass, f.Severity)
	if f.Summary != "" {
		redacted, _ := jsanalysis.RedactText(f.Summary)
		fmt.Fprintf(&b, "\nSummary:\n%s\n", redacted)
	}
	if f.Impact != "" {
		redacted, _ := jsanalysis.RedactText(f.Impact)
		fmt.Fprintf(&b, "\nImpact:\n%s\n", redacted)
	}
	body := f.Report
	if body == "" {
		body = f.Evidence
	}
	if body != "" {
		if len(body) > 6000 {
			body = body[:6000] + "\n...[truncated]"
		}
		redacted, _ := jsanalysis.RedactText(body)
		fmt.Fprintf(&b, "\nReport / PoC Evidence:\n%s\n", redacted)
	}
	rows, err := s.m.pg.QueryContext(ctx, `
SELECT traffic_id, COALESCE(role,'proof') FROM finding_traffic WHERE finding_id = $1 ORDER BY id ASC LIMIT 12`, f.ID)
	if err == nil {
		var refs []string
		for rows.Next() {
			var tid, role string
			if rows.Scan(&tid, &role) == nil {
				refs = append(refs, fmt.Sprintf("- [%s] exchange_id=%s", role, tid))
			}
		}
		rows.Close()
		if len(refs) > 0 {
			fmt.Fprintf(&b, "\nBound Traffic Evidence:\n%s\n", strings.Join(refs, "\n"))
		}
	}
	return b.String()
}

func normalizeColdOwnerVerdict(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "accept", "reject", "intended_behavior", "needs_evidence":
		return strings.ToLower(strings.TrimSpace(v))
	default:
		return "accept"
	}
}

func normalizeColdOwnerConfidence(c string) string {
	switch strings.ToLower(strings.TrimSpace(c)) {
	case "high", "medium", "low":
		return strings.ToLower(strings.TrimSpace(c))
	default:
		return "medium"
	}
}
