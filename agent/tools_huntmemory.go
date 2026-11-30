package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "obsidra-sdk/tool"

	"obsidra/db"
)

// Hunt memory tools: what previous tasks already learned about a host.
//
// The exploration graph is per task, so without this a new task re-walks directions that
// were already exhausted and misses techniques that already worked. Recording is automatic
// (confirmed findings record a win, exhausted/blocked intents record a dead end); this tool
// is the recall side.

// HuntMemoryStore is the cross-task memory a ToolSet can read.
type HuntMemoryStore interface {
	SearchHuntMemory(ctx context.Context, q db.HuntMemoryQuery) ([]db.HuntMemory, error)
	// SearchHuntMemoryClusters returns the same rows aggregated by technique cluster, so
	// three phrasings of one dead end read as one lesson instead of three.
	SearchHuntMemoryClusters(ctx context.Context, q db.HuntMemoryQuery) ([]db.HuntMemoryCluster, error)
}

// SetHuntMemory wires cross-task memory. Without it the tool is absent rather than empty.
func (t *ToolSet) SetHuntMemory(m HuntMemoryStore) { t.huntMemory = m }

// huntMemoryTools returns nil when memory is not wired.
func (t *ToolSet) huntMemoryTools() []actool.CoreTool {
	if t.huntMemory == nil || t.ts == nil {
		return nil
	}
	return []actool.CoreTool{t.huntMemoryTool()}
}

func (t *ToolSet) huntMemoryTool() actool.CoreTool {
	return t.readExpTool("hunt_memory",
		"Recall what earlier tasks learned about a host: which techniques already worked there and which directions were already exhausted. Check this before starting a direction on a host that may have been hunted before - a dead end repeated is budget spent for nothing, and a known way in is the fastest path to a finding.\n"+
			"Returned rows carry attempts/successes/failures and the last note; the clusters array sums every phrasing of the same approach (family/channel, e.g. sqli/time-based), so read the cluster totals when deciding whether a direction is really dead. Filter with only_dead_ends to see what to avoid, only_worked to see what paid before.\n"+
			"ⓘMemory is guidance, not proof: a direction that failed before can still work after the target changed, so treat it as a reason to deprioritise, not to refuse.",
		obj(map[string]any{
			"host":           str("hostname to recall memory for (e.g. api.example.com); its subdomains/root domain are matched too"),
			"root_domain":    str("optional root domain (e.g. example.com) to include memory stored for sibling hosts"),
			"vuln_class":     str("optional class filter (idor, ssrf, xss, sqli, auth-bypass, ...)"),
			"only_dead_ends": map[string]any{"type": "boolean", "description": "only directions that failed more often than they worked"},
			"only_worked":    map[string]any{"type": "boolean", "description": "only directions that have ever produced a finding"},
			"limit":          map[string]any{"type": "integer", "description": "max rows (default 20, max 50)"},
			"clusters_only":  map[string]any{"type": "boolean", "description": "skip the raw rows and return only the aggregated clusters"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host         string `json:"host"`
				RootDomain   string `json:"root_domain"`
				VulnClass    string `json:"vuln_class"`
				OnlyDeadEnd  bool   `json:"only_dead_ends"`
				OnlyWorked   bool   `json:"only_worked"`
				Limit        int    `json:"limit"`
				ClustersOnly bool   `json:"clusters_only"`
			}
			_ = json.Unmarshal(in, &a)
			q := db.HuntMemoryQuery{
				Host: strings.TrimSpace(a.Host), RootDomain: strings.TrimSpace(a.RootDomain),
				OnlyDead: a.OnlyDeadEnd, OnlyWorked: a.OnlyWorked, Limit: a.Limit,
			}
			if c := strings.TrimSpace(a.VulnClass); c != "" {
				q.Class = &c
			}
			if q.Host == "" && q.RootDomain == "" {
				return actool.Text(`{"error":"pass host or root_domain: memory is keyed by host"}`), nil
			}
			clusters, err := t.huntMemory.SearchHuntMemoryClusters(ctx, q)
			if err != nil {
				return actool.Text(`{"error":` + jsonString(err.Error()) + `}`), nil
			}
			out := map[string]any{
				"count":         len(clusters),
				"clusters":      clusters,
				"cluster_count": len(clusters),
			}
			if !a.ClustersOnly {
				rows, err := t.huntMemory.SearchHuntMemory(ctx, q)
				if err != nil {
					return actool.Text(`{"error":` + jsonString(err.Error()) + `}`), nil
				}
				out["rows"] = rows
				out["row_count"] = len(rows)
			}
			if len(clusters) == 0 {
				out["note"] = "no memory for this host yet: either it was never hunted here, or this is the first direction recorded"
			}
			raw, _ := json.Marshal(out)
			return actool.Text(string(raw)), nil
		})
}

// jsonString quotes a string for the hand-built error payload above.
func jsonString(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}
