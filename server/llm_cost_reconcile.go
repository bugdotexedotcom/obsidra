package server

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// settingLLMCostReconcile records that the one-shot provider-cost reconciliation ran.
const settingLLMCostReconcile = "llm_cost_provider_reconcile_v1"

// openRouterGenerationCost extracts the provider's actual charge from
// GET /api/v1/generation?id=<id>. It is the same figure the ledger prefers when the
// gateway reports usage.cost inline; the lookup is the fallback for calls where it did
// not (older profiles, gateways that omit the field, interrupted streams).
func openRouterGenerationCost(body []byte) (float64, bool) {
	var resp struct {
		Data *struct {
			TotalCost *float64 `json:"total_cost"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.Data == nil || resp.Data.TotalCost == nil {
		return 0, false
	}
	return *resp.Data.TotalCost, true
}

// reconcileProviderCosts fills in provider-reported cost for ledger rows that carry an
// OpenRouter generation id but no provider figure, then records itself as done. Runs at
// startup in the background: it only touches money, never a live request.
func (s *Server) reconcileProviderCosts() {
	pg := s.m.PG()
	if pg == nil {
		return
	}
	if v, _, _ := pg.GetSetting(settingLLMCostReconcile); v == "true" {
		return
	}
	prof, err := pg.ActiveProfile()
	if err != nil || prof == nil {
		return
	}
	base := strings.TrimRight(strings.TrimSpace(prof.BaseURL), "/")
	if !strings.Contains(strings.ToLower(base), "openrouter.ai") || prof.APIKey == "" {
		return // no provider billing endpoint to ask
	}

	type gap struct {
		id  int64
		gen string
	}
	rows, err := pg.Query(`
SELECT id, generation_id FROM llm_usage
 WHERE generation_id <> '' AND COALESCE(cost_source,'') <> 'provider'
 ORDER BY id DESC LIMIT 200`)
	if err != nil {
		log.Printf("[llmcost] looking for unpriced provider costs: %v", err)
		return
	}
	var gaps []gap
	for rows.Next() {
		var g gap
		if err := rows.Scan(&g.id, &g.gen); err != nil {
			rows.Close()
			log.Printf("[llmcost] scanning an unpriced provider cost: %v", err)
			return
		}
		gaps = append(gaps, g)
	}
	rows.Close()
	if len(gaps) > 0 {
		client := &http.Client{Timeout: 20 * time.Second}
		fixed := 0
		for _, g := range gaps {
			req, rerr := http.NewRequest(http.MethodGet, base+"/generation?id="+url.QueryEscape(g.gen), nil)
			if rerr != nil {
				continue
			}
			req.Header.Set("Authorization", "Bearer "+prof.APIKey)
			resp, derr := client.Do(req)
			if derr != nil {
				continue
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				continue
			}
			if cost, ok := openRouterGenerationCost(body); ok {
				if _, uerr := pg.Exec(`UPDATE llm_usage SET cost_usd=$1, cost_source='provider' WHERE id=$2`, cost, g.id); uerr == nil {
					fixed++
				}
			}
		}
		log.Printf("[llmcost] reconciled %d provider-reported cost(s) from OpenRouter (out of %d gap(s))", fixed, len(gaps))
	}
	if err := pg.SetSetting(settingLLMCostReconcile, "true"); err != nil {
		log.Printf("[llmcost] recording the reconciliation pass: %v", err)
	}
}
