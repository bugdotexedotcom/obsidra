package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"obsidra-sdk/llm"
	"obsidra/db"
	"obsidra/jsanalysis"
)

// Cold-reader prompts: each role is a dedicated 1-page prompt sharing ZERO
// instructions, history, or write tools with the report writer or with each other.
// Neither role has update_finding_report; they can ONLY judge and emit JSON.
const coldTriagerSystemPrompt = `You are an independent Bug Bounty Triager reading a vulnerability report COLD.
You have ZERO shared context with the researcher who wrote it, and you CANNOT edit or rewrite the report.

Evaluate ONLY the supplied report and its bound raw HTTP evidence on four strict axes:
1. Reproducibility: does the raw HTTP proof actually demonstrate the claimed vulnerability (not speculation, version match, or client-only assumption)?
2. Impact & Severity: does the claimed severity match real security impact?
3. Scope & Validity: is this a real vulnerability (not a decoy, soft-404, missing negative control, or non-security bug)?
4. Self-Duplicate Check: compare against the list of existing findings in the same task/program; if this is the same root cause on the same surface as an existing finding, mark verdict="duplicate" and set duplicate_of to that finding's numeric id.

Return ONLY valid JSON (no markdown fences, no prose outside JSON):
{
  "verdict": "accept | reject | needs_evidence | duplicate",
  "confidence": "high | medium | low",
  "duplicate_of": null,
  "severity_ok": true,
  "summary": "1-2 sentences explaining your verdict from the raw evidence",
  "issues": ["specific missing proof, overclaim, or mismatch"]
}`

const coldComponentOwnerSystemPrompt = `You are the Principal Engineer who OWNS the affected application component, reading a security report COLD.
You have ZERO shared context with the researcher or the triager, and you CANNOT edit or rewrite the report.

Your sole job is adversarial engineering scrutiny:
1. Could the observed response be intended behavior, a public/non-sensitive resource, a decoy/honeypot, or self-only impact (attacking your own account)?
2. Is there a missing negative control baseline proving that an unauthorized principal actually gained access/effect they should not have?
3. Does the bound HTTP evidence actually prove a broken server-side security boundary, or is it an assumption?

Be fair: if the raw evidence genuinely breaks a security boundary with a clear control comparison, return verdict="accept". Otherwise return "intended_behavior", "needs_evidence", or "reject" with exact technical objections.

Return ONLY valid JSON (no markdown fences, no prose outside JSON):
{
  "verdict": "accept | reject | intended_behavior | needs_evidence",
  "confidence": "high | medium | low",
  "summary": "1-2 sentences from the component owner's perspective",
  "objections": ["specific technical defense or missing control"]
}`

// ColdReviewVerdict is the parsed JSON output from either cold reader.
type ColdReviewVerdict struct {
	Verdict     string   `json:"verdict"`
	Confidence  string   `json:"confidence"`
	DuplicateOf *int64   `json:"duplicate_of,omitempty"`
	SeverityOK  *bool    `json:"severity_ok,omitempty"`
	Summary     string   `json:"summary"`
	Issues      []string `json:"issues,omitempty"`
	Objections  []string `json:"objections,omitempty"`
}

// ColdReviewOutcome aggregates the three strictly isolated review passes:
// Cold Triager + Cold Component Owner + Clean-Session Evidence Control Check.
type ColdReviewOutcome struct {
	FindingID    int64                 `json:"finding_id"`
	ColdVerified bool                  `json:"cold_verified"`
	Triager      *db.FindingColdReview `json:"cold_triager,omitempty"`
	Owner        *db.FindingColdReview `json:"cold_owner,omitempty"`
	CleanReplay  *db.FindingColdReview `json:"clean_replay,omitempty"`
}

// RunColdReview executes isolated Cold Triager, Cold Component Owner, and Clean
// Evidence Replay checks against a finding without exposing any writer context
// or report-editing tools to the reviewers.
func (s *Server) RunColdReview(ctx context.Context, findingID int64) (ColdReviewOutcome, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return ColdReviewOutcome{}, fmt.Errorf("cold review storage unavailable")
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		return ColdReviewOutcome{}, err
	}
	if f == nil {
		return ColdReviewOutcome{}, fmt.Errorf("finding %d not found", findingID)
	}
	var taskID int64
	if f.TaskID != nil {
		taskID = *f.TaskID
	}
	prov, model, ok := s.providerForTaskBackground(taskID)
	if !ok {
		return ColdReviewOutcome{}, fmt.Errorf("no LLM profile available for cold review")
	}

	// Build strictly cold packet: report text + bound traffic summaries + sibling titles (no worker transcript!).
	packet := s.buildColdReviewPacket(ctx, f)
	siblings := s.buildSameTaskSiblingPacket(ctx, f)

	out := ColdReviewOutcome{FindingID: findingID}

	// Pass 1: Cold Triager (with same-program sibling list for self-duplicate convergence).
	triagerPrompt := packet
	if siblings != "" {
		triagerPrompt += "\n\nExisting findings on this same task (check for self-duplicates):\n" + siblings
	}
	if tv, terr := callColdReader(ctx, prov, coldTriagerSystemPrompt, triagerPrompt); terr == nil {
		rec, rerr := s.m.pg.RecordFindingColdReview(ctx, db.FindingColdReview{
			FindingID:   findingID,
			Role:        db.ColdRoleTriager,
			Verdict:     normalizeColdVerdict(tv.Verdict, "needs_evidence"),
			Confidence:  normalizeConfidence(tv.Confidence),
			DuplicateOf: tv.DuplicateOf,
			Summary:     tv.Summary,
			Details:     map[string]any{"issues": tv.Issues, "severity_ok": tv.SeverityOK},
			Model:       model,
		})
		if rerr == nil {
			out.Triager = &rec
		}
	} else {
		log.Printf("[cold-review] finding %d cold_triager failed: %v", findingID, terr)
	}

	// Pass 2: Cold Component Owner (ZERO triager verdict, ZERO writer context).
	if ov, oerr := callColdReader(ctx, prov, coldComponentOwnerSystemPrompt, packet); oerr == nil {
		rec, rerr := s.m.pg.RecordFindingColdReview(ctx, db.FindingColdReview{
			FindingID:  findingID,
			Role:       db.ColdRoleOwner,
			Verdict:    normalizeColdVerdict(ov.Verdict, "needs_evidence"),
			Confidence: normalizeConfidence(ov.Confidence),
			Summary:    ov.Summary,
			Details:    map[string]any{"objections": ov.Objections},
			Model:      model,
		})
		if rerr == nil {
			out.Owner = &rec
		}
	} else {
		log.Printf("[cold-review] finding %d cold_owner failed: %v", findingID, oerr)
	}

	// Pass 3: Deterministic evidence-control audit (clean_replay tier check).
	replayVerdict, replaySummary, replayDetails := s.evaluateFindingEvidenceControl(ctx, f)
	if rec, rerr := s.m.pg.RecordFindingColdReview(ctx, db.FindingColdReview{
		FindingID:  findingID,
		Role:       db.ColdRoleCleanReplay,
		Verdict:    replayVerdict,
		Confidence: "high",
		Summary:    replaySummary,
		Details:    replayDetails,
		Model:      "deterministic",
	}); rerr == nil {
		out.CleanReplay = &rec
	}

	out.ColdVerified = out.Triager != nil && out.Triager.Verdict == "accept" &&
		out.Owner != nil && out.Owner.Verdict == "accept" &&
		(out.CleanReplay == nil || out.CleanReplay.Verdict != "not_reproduced")

	return out, nil
}

func callColdReader(ctx context.Context, prov llm.Provider, systemPrompt, userPrompt string) (*ColdReviewVerdict, error) {
	callCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	// Zero Tools passed: cold reviewers structurally CANNOT call update_finding_report or any mutating tool.
	msg, _, _, err := prov.Complete(callCtx, llm.CompletionRequest{
		System:    []string{systemPrompt},
		Messages:  []llm.Message{llm.UserText(userPrompt)},
		MaxTokens: 900,
	})
	if err != nil {
		return nil, err
	}
	return parseColdReviewJSON(extractLLMMessageText(msg))
}

func parseColdReviewJSON(raw string) (*ColdReviewVerdict, error) {
	text := strings.TrimSpace(raw)
	if idx := strings.IndexByte(text, '{'); idx >= 0 {
		text = text[idx:]
	}
	if idx := strings.LastIndexByte(text, '}'); idx >= 0 {
		text = text[:idx+1]
	}
	var v ColdReviewVerdict
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func (s *Server) buildColdReviewPacket(ctx context.Context, f *db.DBFinding) string {
	var b strings.Builder
	title := f.Name
	if title == "" {
		title = f.VulnClass
	}
	fmt.Fprintf(&b, "Finding #%d\nTitle: %s\nClass: %s\nSeverity: %s\nStatus: %s\n", f.ID, title, f.VulnClass, f.Severity, f.Status)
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
	// Include bound traffic refs (proof vs baseline) from finding_traffic if present.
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
		} else {
			b.WriteString("\nBound Traffic Evidence: NONE (no recorded HTTP exchanges bound to this finding)\n")
		}
	}
	return b.String()
}

func (s *Server) buildSameTaskSiblingPacket(ctx context.Context, f *db.DBFinding) string {
	if f.TaskID == nil || *f.TaskID <= 0 {
		return ""
	}
	rows, err := s.m.pg.QueryContext(ctx, `
SELECT id, severity, COALESCE(NULLIF(name,''), vuln_class) FROM findings
WHERE task_id = $1 AND id <> $2 AND COALESCE(status,'pending') <> 'false_positive'
ORDER BY id ASC LIMIT 30`, *f.TaskID, f.ID)
	if err != nil {
		return ""
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var id int64
		var sev, name string
		if rows.Scan(&id, &sev, &name) == nil {
			lines = append(lines, fmt.Sprintf("- #%d [%s] %s", id, sev, name))
		}
	}
	return strings.Join(lines, "\n")
}

// evaluateFindingEvidenceControl checks deterministically whether the finding has
// bound proof traffic and a distinct negative-control baseline in recorded traffic.
func (s *Server) evaluateFindingEvidenceControl(ctx context.Context, f *db.DBFinding) (verdict, summary string, details map[string]any) {
	var proofCount, baselineCount int
	rows, err := s.m.pg.QueryContext(ctx, `SELECT traffic_id, COALESCE(role,'proof') FROM finding_traffic WHERE finding_id = $1`, f.ID)
	if err != nil {
		return "inconclusive", "could not inspect bound traffic rows", map[string]any{"error": err.Error()}
	}
	var proofIDs, baselineIDs []string
	for rows.Next() {
		var tid, role string
		if rows.Scan(&tid, &role) != nil {
			continue
		}
		exists := s.verifyTrafficExchange(ctx, tid)
		if !exists {
			continue
		}
		if strings.EqualFold(role, "baseline") || strings.EqualFold(role, "control") {
			baselineCount++
			baselineIDs = append(baselineIDs, tid)
		} else {
			proofCount++
			proofIDs = append(proofIDs, tid)
		}
	}
	rows.Close()
	details = map[string]any{
		"verified_proof_exchanges":    proofCount,
		"verified_baseline_exchanges": baselineCount,
		"proof_ids":                   proofIDs,
		"baseline_ids":                baselineIDs,
	}
	switch {
	case proofCount > 0 && baselineCount > 0:
		return "replay_stable", fmt.Sprintf("verified %d recorded proof exchange(s) paired with %d negative-control baseline exchange(s)", proofCount, baselineCount), details
	case proofCount > 0:
		return "inconclusive", fmt.Sprintf("verified %d recorded proof exchange(s), but NO negative-control baseline exchange is bound", proofCount), details
	default:
		return "not_reproduced", "no verified recorded HTTP proof exchanges are bound to this finding", details
	}
}

func normalizeColdVerdict(v, fallback string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "accept", "reject", "needs_evidence", "duplicate", "intended_behavior",
		"poc_verified", "replay_stable", "not_reproduced", "inconclusive":
		return strings.ToLower(strings.TrimSpace(v))
	default:
		return fallback
	}
}

func normalizeConfidence(c string) string {
	switch strings.ToLower(strings.TrimSpace(c)) {
	case "high", "medium", "low":
		return strings.ToLower(strings.TrimSpace(c))
	default:
		return "medium"
	}
}

// POST /api/exploration/findings/{id}/cold-review — runs isolated Cold Triager +
// Cold Component Owner + Evidence Control check on demand.
func (s *Server) runFindingColdReviewHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	outcome, err := s.RunColdReview(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, outcome)
}

// GET /api/exploration/findings/{id}/cold-reviews — lists persisted cold-reader verdicts.
func (s *Server) listFindingColdReviewsHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	items, err := s.m.pg.ListFindingColdReviews(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"finding_id": id, "reviews": items})
}
