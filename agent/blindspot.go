package agent

import (
	"fmt"
	"sort"
	"strings"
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

	if !monoculture && !plateau && !periodic {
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
