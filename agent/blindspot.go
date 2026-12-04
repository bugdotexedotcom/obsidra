package agent

import (
	"fmt"
	"sort"
	"strings"

	"obsidra/db"
)

// BuildPlannerBlindspotAudit inspects graph_overview deterministically and emits
// a read-only metacognitive Blindspot & Divergence audit block whenever:
//   - class monoculture is detected (top 2 classes >= 65% of >= 8 intents while
//     target-matched classes remain untested), OR
//   - a zero-finding plateau occurs (>= 6 completed intents / facts with 0 findings), OR
//   - every 8th planner round.
//
// Zero LLM calls; forces the planner to audit unvalidated assumptions and diverge
// onto orthogonal surfaces/classes instead of repeating local probes.
func BuildPlannerBlindspotAudit(overview map[string]any, roundCount int) string {
	if len(overview) == 0 {
		return ""
	}

	findingsTotal := intFromAny(overview["findings_total"])
	factsTotal := intFromAny(overview["facts"])

	// Extract class_coverage stats.
	var totalDispatched int
	type clsCount struct {
		cls string
		n   int
	}
	var counts []clsCount
	var starved []string

	if cc, ok := overview["class_coverage"].(map[string]any); ok {
		if byCls, ok := cc["dispatched_by_class"].(map[string]int); ok {
			for k, v := range byCls {
				totalDispatched += v
				counts = append(counts, clsCount{cls: k, n: v})
			}
		} else if byClsAny, ok := cc["dispatched_by_class"].(map[string]any); ok {
			for k, v := range byClsAny {
				n := intFromAny(v)
				totalDispatched += n
				counts = append(counts, clsCount{cls: k, n: n})
			}
		}
		if recs, ok := cc["recommended_untested_classes"].([]map[string]string); ok {
			for _, r := range recs {
				if c := strings.TrimSpace(r["class"]); c != "" {
					starved = append(starved, c)
				}
			}
		} else if recsAny, ok := cc["recommended_untested_classes"].([]any); ok {
			for _, raw := range recsAny {
				if m, ok := raw.(map[string]any); ok {
					if c, _ := m["class"].(string); strings.TrimSpace(c) != "" {
						starved = append(starved, strings.TrimSpace(c))
					}
				}
			}
		}
	}

	sort.Slice(counts, func(i, j int) bool {
		if counts[i].n != counts[j].n {
			return counts[i].n > counts[j].n
		}
		return counts[i].cls < counts[j].cls
	})

	monoculture := false
	top2Ratio := 0
	var topLabels []string
	if totalDispatched >= 8 && len(counts) > 0 {
		topSum := counts[0].n
		topLabels = append(topLabels, fmt.Sprintf("%s(%d)", counts[0].cls, counts[0].n))
		if len(counts) > 1 {
			topSum += counts[1].n
			topLabels = append(topLabels, fmt.Sprintf("%s(%d)", counts[1].cls, counts[1].n))
		}
		top2Ratio = (topSum * 100) / totalDispatched
		if top2Ratio >= 65 && len(starved) > 0 {
			monoculture = true
		}
	}

	plateau := findingsTotal == 0 && (totalDispatched >= 6 || factsTotal >= 6)
	periodic := roundCount > 0 && roundCount%8 == 0

	// Wide-scope portfolio diagnostics: catch flagship fixation, brochureware/trap
	// burn, and missing scout-funnel usage before budget drains away.
	hostFixation := false
	trapBurn := false
	scoutUnderuse := false
	topSpendHost := ""
	topSpendShare := 0
	totalHostSpend := 0
	trapSpend := 0
	unprobedHosts := 0
	scoutDispatched := 0
	var scoutSuggestions []string
	var saturatedNames []string

	if wsp, ok := overview["wide_scope_portfolio"].(map[string]any); ok {
		topSpendHost = strings.TrimSpace(fmt.Sprint(wsp["top_host_by_spend"]))
		if topSpendHost == "<nil>" {
			topSpendHost = ""
		}
		topSpendShare = intFromAny(wsp["top_host_spend_share_pct"])
		totalHostSpend = intFromAny(wsp["total_host_intents_spent"])
		trapSpend = intFromAny(wsp["trap_intents_spent"])
		unprobedHosts = intFromAny(wsp["unprobed_hosts"])
		scoutDispatched = intFromAny(wsp["scout_intents_dispatched"])

		if topSpendShare >= 45 && totalHostSpend >= 10 && unprobedHosts >= 3 {
			hostFixation = true
		}
		if trapSpend >= 3 && (unprobedHosts >= 2 || totalHostSpend >= 6) {
			trapBurn = true
		}
		if unprobedHosts >= 5 && scoutDispatched == 0 && totalDispatched >= 4 {
			scoutUnderuse = true
		}
		if rawCands, ok := wsp["unprobed_scout_candidates"]; ok {
			scoutSuggestions = extractAuthoritiesFromAny(rawCands, 5)
		}
		if rawSat, ok := wsp["saturated_hosts"]; ok {
			saturatedNames = extractAuthoritiesFromAny(rawSat, 4)
		}
	}

	if !monoculture && !plateau && !periodic && !hostFixation && !trapBurn && !scoutUnderuse {
		return ""
	}

	// Collect blocked hypotheses (candidates for reopening when blockers clear).
	var blockedHyps []string
	if ch, ok := overview["closed_hypotheses"].([]map[string]any); ok {
		for _, h := range ch {
			if fmt.Sprint(h["state"]) == "blocked" {
				blockedHyps = append(blockedHyps, fmt.Sprintf("#%v (%v: %s)", h["id"], h["vuln_class"], clipChainStr(fmt.Sprint(h["close_reason"]), 90)))
			}
		}
	}

	// Collect sites without endpoints (unprofiled hosts needing a 4m scout).
	var unprofiled []string
	switch v := overview["sites_without_endpoints"].(type) {
	case []string:
		unprofiled = append(unprofiled, v...)
	case []any:
		for _, s := range v {
			if str := strings.TrimSpace(fmt.Sprint(s)); str != "" {
				unprofiled = append(unprofiled, str)
			}
		}
	}

	var b strings.Builder
	b.WriteString("\n\n### Blindspot & Divergence Audit (pause and check assumptions before calling add_intent)\n")
	if monoculture {
		b.WriteString(fmt.Sprintf("- **Class monoculture detected**: %s account for %d%% of %d dispatched intents. Starved target-matched classes: %s.\n",
			strings.Join(topLabels, " + "), top2Ratio, totalDispatched, strings.Join(starved, ", ")))
	}
	if plateau {
		b.WriteString(fmt.Sprintf("- **Zero-finding plateau**: %d findings after %d dispatched intents / %d facts. Stop repeating incremental variations of the same probe.\n",
			findingsTotal, totalDispatched, factsTotal))
	}
	if hostFixation {
		b.WriteString(fmt.Sprintf("- **Wide-scope host fixation**: %s consumed %d%% of host spend (%d total) while %d in-scope hosts remain unprobed. Park saturated hosts and rotate to high-EV non-prod/API/acquired-root targets.\n",
			topSpendHost, topSpendShare, totalHostSpend, unprobedHosts))
	}
	if trapBurn {
		b.WriteString(fmt.Sprintf("- **Low-EV trap burn**: %d intents spent on brochureware/careers/telemetry hosts (`low_ev_traps`). Stop testing marketing/SaaS traps and reallocate to `commit_targets` or `unprobed_scout_candidates`.\n", trapSpend))
	}
	if scoutUnderuse {
		extra := ""
		if len(scoutSuggestions) > 0 {
			extra = " Top unprobed candidates: " + strings.Join(scoutSuggestions, ", ") + "."
		}
		b.WriteString(fmt.Sprintf("- **Scout funnel unused**: %d unprobed hosts remain with 0 `tier=\"scout\"` intents dispatched. Run `wide_scope_triage` or dispatch cheap 4-minute `tier=\"scout\"` intents before spending heavy `standard` workers.%s\n", unprobedHosts, extra))
	}
	if len(saturatedNames) > 0 {
		b.WriteString("- **Saturated hosts (do NOT add more intents without a brand-new credential/foothold)**: " + strings.Join(saturatedNames, ", ") + ".\n")
	}
	if len(blockedHyps) > 0 {
		if len(blockedHyps) > 4 {
			blockedHyps = blockedHyps[:4]
		}
		b.WriteString("- **Blocked hypotheses (parked on operational blockers, NOT disproven)**: " + strings.Join(blockedHyps, "; ") + ". If newer intel/creds/WAF bypasses clear a blocker, reopen with new_evidence + reopen_reason.\n")
	}
	if len(unprofiled) > 0 {
		if len(unprofiled) > 5 {
			unprofiled = unprofiled[:5]
		}
		b.WriteString("- **Unprofiled hosts without endpoints**: " + strings.Join(unprofiled, ", ") + ". Dispatch cheap 4-minute `tier=\"scout\"` intents before committing deep workers.\n")
	}
	b.WriteString("- **Required divergence check**: Question 3 assumptions before dispatching: (1) did a 403/404 come from edge/CDN normalization rather than backend auth? (2) did you test alternate HTTP verbs/content-types (PUT/PATCH/JSON/GraphQL/multipart) and cross-tenant/multi-role state transitions? (3) for any single doubtful negative on a high-value route, dispatch one `tier=\"alt_vendor\"` second-opinion intent instead of repeating the same phrasing.\n")
	return b.String()
}

func intFromAny(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	default:
		return 0
	}
}

func extractAuthoritiesFromAny(raw any, limit int) []string {
	var out []string
	switch list := raw.(type) {
	case []db.WildcardHostScore:
		for _, item := range list {
			if auth := strings.TrimSpace(item.Authority); auth != "" {
				out = append(out, auth)
				if len(out) >= limit {
					break
				}
			}
		}
	case []map[string]any:
		for _, item := range list {
			if auth, _ := item["authority"].(string); strings.TrimSpace(auth) != "" {
				out = append(out, strings.TrimSpace(auth))
				if len(out) >= limit {
					break
				}
			}
		}
	case []any:
		for _, elem := range list {
			if m, ok := elem.(map[string]any); ok {
				if auth, _ := m["authority"].(string); strings.TrimSpace(auth) != "" {
					out = append(out, strings.TrimSpace(auth))
					if len(out) >= limit {
						break
					}
				}
			}
		}
	}
	return out
}
