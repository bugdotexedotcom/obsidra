package agent

import (
	"encoding/json"
	"strings"
	"time"

	"obsidra/db"
	"obsidra/llmpool"
)

// IntentTier selects execution budget, compaction ceiling, sub-probe capability,
// and LLM pool routing preference per intent.
type IntentTier string

const (
	TierStandard        IntentTier = "standard"
	TierScout           IntentTier = "scout"
	TierChainLead       IntentTier = "chain_lead"
	TierAltVendor       IntentTier = "alt_vendor"
	TierCandidatePrereq IntentTier = "candidate_prereq"
)

// NormalizeIntentTier validates a tier string, returning "" when unknown.
func NormalizeIntentTier(raw string) IntentTier {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "scout", "scout_fast", "fast":
		return TierScout
	case "chain_lead", "general", "deep", "deep_flagship":
		return TierChainLead
	case "alt_vendor", "recheck", "second_opinion":
		return TierAltVendor
	case "candidate_prereq", "candidate", "prerequisite_first":
		return TierCandidatePrereq
	case "standard":
		return TierStandard
	default:
		return ""
	}
}

// ResolveIntentTier determines the execution tier for an intent from its explicit
// payload tier field and class-agnostic structural work-shape cues (escalation
// finding, continuation checkpoint, priority/grounded/cost_units, scout profiling,
// prerequisite closure, or doubtful-negative re-check).
func ResolveIntentTier(intent *db.Node) IntentTier {
	return ResolveIntentTierWithStore(nil, intent)
}

// ResolveIntentTierWithStore extends ResolveIntentTier with graph-parent signals
// (auto-promoting to chain_lead when the intent derives directly from a chain
// checkpoint, a verified capability, or an existing vulnerability node).
func ResolveIntentTierWithStore(ts *db.ExplorationStore, intent *db.Node) IntentTier {
	if intent == nil || len(intent.Payload) == 0 {
		return TierStandard
	}
	var p struct {
		Tier                     string  `json:"tier"`
		Summary                  string  `json:"summary"`
		EscalationFindingID      int64   `json:"escalation_finding_id"`
		ContinuationCheckpointID int64   `json:"continuation_checkpoint_id"`
		HypothesisID             int64   `json:"hypothesis_id"`
		Grounded                 bool    `json:"grounded"`
		CostUnits                float64 `json:"cost_units"`
	}
	if json.Unmarshal(intent.Payload, &p) != nil {
		return TierStandard
	}
	if t := NormalizeIntentTier(p.Tier); t != "" {
		return t
	}
	// Strong structural chain signals (class-agnostic): continuation checkpoint,
	// escalation finding, high-priority grounded lead, or declared multi-step cost.
	if p.EscalationFindingID > 0 || p.ContinuationCheckpointID > 0 {
		return TierChainLead
	}
	if p.CostUnits >= 2.0 || (p.Grounded && intent.Priority >= 8) {
		return TierChainLead
	}
	low := strings.ToLower(p.Summary)
	if strings.Contains(low, "delta-scout") || strings.Contains(low, "4-minute scout") ||
		strings.Contains(low, "scout only") || strings.Contains(low, "profile host") ||
		strings.HasPrefix(strings.TrimSpace(low), "scout ") {
		return TierScout
	}
	if strings.Contains(low, "re-check") || strings.Contains(low, "recheck") ||
		strings.Contains(low, "second opinion") || strings.Contains(low, "alt_vendor") {
		return TierAltVendor
	}
	if strings.Contains(low, "candidate prerequisite") || strings.Contains(low, "prerequisite-first") ||
		strings.Contains(low, "needs_evidence") {
		return TierCandidatePrereq
	}
	if strings.Contains(low, "multi-hop") || strings.Contains(low, "multi-stage") ||
		strings.Contains(low, "chain into") || strings.Contains(low, "escalate ") {
		return TierChainLead
	}
	// Graph-parent auto-promotion: if this intent derives from a chain checkpoint,
	// a verified capability, or an existing finding, promote to chain_lead automatically
	// without requiring the planner to remember magic phrases or tier="chain_lead".
	if ts != nil && intent.ID > 0 {
		if edges, err := ts.Edges(2000); err == nil {
			hasNonOriginParent := false
			for _, e := range edges {
				if e.To != intent.ID || e.Rel != db.RelDerivedFrom {
					continue
				}
				n, gerr := ts.GetNode(e.From)
				if gerr != nil || n == nil {
					continue
				}
				if n.Kind == db.KindFinding {
					return TierChainLead
				}
				if n.Kind == db.KindFact {
					if _, isCP := ParseChainCheckpointNode(n); isCP {
						return TierChainLead
					}
					if capNode, isCap := isCapabilityNode(n); isCap && capNode.Verified {
						return TierChainLead
					}
					if n.State != "origin" {
						hasNonOriginParent = true
					}
				}
			}
			// Cold, ungrounded low-effort exploration (cost_units <= 0.5 or low priority
			// with no parent/hypothesis) automatically runs as a fast bounded scout.
			if (p.CostUnits > 0 && p.CostUnits <= 0.5) ||
				(intent.Priority > 0 && intent.Priority <= 4 && !p.Grounded && p.HypothesisID == 0 && !hasNonOriginParent) {
				return TierScout
			}
		}
	} else if p.CostUnits > 0 && p.CostUnits <= 0.5 {
		return TierScout
	}
	return TierStandard
}

// TierSubprobeLimits returns (maxConcurrent, maxTotal) for spawn_subprobe by
// execution tier. All active testing tiers except fast read-only scout and
// alt_vendor get bounded sub-probe offload so noisy chores never blow main context.
func TierSubprobeLimits(tier IntentTier) (maxConcurrent int, maxTotal int) {
	switch tier {
	case TierChainLead, TierCandidatePrereq:
		return subprobeMaxConcurrent, subprobeMaxTotal
	case TierStandard:
		return 1, 3
	default:
		return 0, 0
	}
}

// buildCanonicalIntentPayloadFields extracts canonical coordinate links, execution
// tier, and continuation checkpoint references so they are persisted onto the
// intent node payload and readable at worker launch and settlement time.
func buildCanonicalIntentPayloadFields(it intentItem) map[string]any {
	out := map[string]any{}
	if hid := pid(it.HypothesisID); hid > 0 {
		out["hypothesis_id"] = hid
	}
	if rid := pid(it.RouteID); rid > 0 {
		out["route_id"] = rid
	}
	if iid := pid(it.InputID); iid > 0 {
		out["input_id"] = iid
	}
	if tier := NormalizeIntentTier(it.Tier); tier != "" && tier != TierStandard {
		out["tier"] = string(tier)
	}
	if it.ContinuationCheckpointID > 0 {
		out["continuation_checkpoint_id"] = it.ContinuationCheckpointID
	}
	return out
}

// TierBudget returns the effective wall-clock duration, compaction window, and
// llmpool preference for one intent tier.
func TierBudget(tier IntentTier, defaultRunTimeout time.Duration, modelWindow int) (time.Duration, int, llmpool.Preference) {
	baseWin := workerCompactionWindow(modelWindow)
	switch tier {
	case TierScout:
		win := baseWin
		if win <= 0 || win > 32_000 {
			win = 32_000
		}
		return 4 * time.Minute, win, llmpool.PreferenceFast
	case TierChainLead:
		dur := defaultRunTimeout
		if dur > 0 && dur < 35*time.Minute {
			dur = 35 * time.Minute
		}
		win := 128_000
		if modelWindow > 0 && modelWindow < win {
			win = modelWindow
		}
		if baseWin > win {
			win = baseWin
		}
		return dur, win, llmpool.PreferenceDefault
	case TierCandidatePrereq:
		dur := defaultRunTimeout
		if dur > 0 && dur < 25*time.Minute {
			dur = 25 * time.Minute
		}
		win := 96_000
		if modelWindow > 0 && modelWindow < win {
			win = modelWindow
		}
		if baseWin > win {
			win = baseWin
		}
		return dur, win, llmpool.PreferenceDefault
	case TierAltVendor:
		return defaultRunTimeout, baseWin, llmpool.PreferenceAltVendor
	default:
		return defaultRunTimeout, baseWin, llmpool.PreferenceDefault
	}
}

func tierGuidanceBlock(tier IntentTier) string {
	switch tier {
	case TierScout:
		return "\n\n### Execution tier: SCOUT (4 minutes, read-only profiling)\n" +
			"You are a fast, bounded 4-minute scout. Do NOT run deep exploitation or heavy fuzzing. Your only job is to profile the surface quickly: identify tech stack, WAF/CDN, authentication scheme (JWT/cookies/SSO/OAuth), API style (REST/GraphQL/gRPC), JS bundle entrypoints, and highest-value custom routes. Persist newly discovered endpoints with `insert_assets` and one compact structured profile via `record_fact`, then stop."
	case TierChainLead:
		return "\n\n### Execution tier: CHAIN LEAD (extended budget + sub-probe offload)\n" +
			"You own a high-value multi-stage exploit chain with an extended wall-clock budget and wider reasoning window. Keep your main context clean: use `spawn_subprobe` (max 2 concurrent, 3–4 minute bounded fast probes) for noisy chores (JS bundle mining, endpoint/param fuzzing, WAF bypass sweeps, single-request checks) so raw command dumps do not trigger compaction before Hop 3–4. Bank every proven rung immediately via `record_fact` / `record_capability` citing exact `traffic_get` IDs."
	case TierAltVendor:
		return "\n\n### Execution tier: ALT-VENDOR SECOND OPINION\n" +
			"You are running on an alternate model family to independently re-check a prior negative or stalled direction. Do not rubber-stamp the earlier conclusion: verify the exact assumption that failed (edge vs backend 403, missing header/content-type, alternate HTTP method, different role/tenant) with a fresh paired control request."
	case TierCandidatePrereq:
		return "\n\n### Execution tier: CANDIDATE PREREQUISITE-FIRST\n" +
			"You are running a CANDIDATE prerequisite-first pass: a vulnerable primitive is already observed, but one specific attacker prerequisite remains unresolved (e.g. victim UUID/identifier acquisition, delivery vector, or credential liveness). Work ONLY on resolving that exact prerequisite first—do NOT polish reports or brainstorm unrelated escalations while it is unresolved. Never count reading victim identifiers from Account B's own session as attacker acquisition. Systematically test attacker-reachable sources (list/search/autocomplete/sharing/public profiles/JS bundles/GraphQL/error & redirect leaks/predictability). If reachable: bind the acquisition traffic with `bind_finding_traffic` and complete the proof. If all plausible attacker-reachable sources fail: record a clean disproof fact via `record_fact` listing every checked source so the finding can be closed."
	default:
		return ""
	}
}
