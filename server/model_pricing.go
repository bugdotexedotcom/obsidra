package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"obsidra/llmrec"
)

// cataloguePrice is one model's price as its provider publishes it, per token.
type cataloguePrice struct {
	Prompt         string `json:"prompt"`
	Completion     string `json:"completion"`
	InputCacheRead string `json:"input_cache_read"`
}

type catalogueModel struct {
	ID      string         `json:"id"`
	Pricing cataloguePrice `json:"pricing"`
}

// fetchCatalogueRates reads a provider's model catalogue and converts its per-token
// prices to the per-million rates llmrec uses. OpenRouter-shaped (GET /models with a
// pricing object) is the only format implemented: it is the provider this deployment
// routes through, and guessing at others would produce wrong money numbers.
func fetchCatalogueRates(ctx context.Context, client *http.Client, baseURL, apiKey string) (map[string]llmrec.Rate, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return nil, nil // nothing to ask
	}
	// Any OpenAI-compatible gateway may expose GET /models; only those that publish a
	// pricing object produce rates, so a catalogue without prices is simply ignored.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/models", nil)
	if err != nil {
		return nil, err
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil // catalogue unavailable: keep the current table
	}
	var body struct {
		Data []catalogueModel `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	out := make(map[string]llmrec.Rate, len(body.Data))
	for _, m := range body.Data {
		if m.ID == "" {
			continue
		}
		rate := llmrec.Rate{
			InputPerM:     perTokenToPerMillion(m.Pricing.Prompt),
			OutputPerM:    perTokenToPerMillion(m.Pricing.Completion),
			CacheReadPerM: perTokenToPerMillion(m.Pricing.InputCacheRead),
		}
		if rate.InputPerM == 0 && rate.OutputPerM == 0 {
			continue // unpriced (e.g. a free router): leave it unknown rather than "free"
		}
		out[m.ID] = rate
	}
	return out, nil
}

// defaultPriceFeedURL is a public, daily-maintained model price map (LiteLLM's
// catalogue). Prices change, so they are data refreshed on a schedule - never a
// pinned table. OBSIDRA_LLM_PRICE_FEED overrides it with any URL or local file.
const defaultPriceFeedURL = "https://raw.githubusercontent.com/BerriAI/litellm/main/model_prices_and_context_window.json"

// fetchPriceFeed reads an external model price feed from a URL or a local file and
// converts it to per-million rates. Two shapes are accepted: OpenRouter-style
// {"data":[{"id","pricing"}]} and LiteLLM-style {id: {per-token cost fields}}.
func fetchPriceFeed(ctx context.Context, client *http.Client, source string) (map[string]llmrec.Rate, error) {
	source = strings.TrimSpace(source)
	if source == "" {
		return nil, nil
	}
	var body []byte
	if strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://") {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("price feed %s: status %d", source, resp.StatusCode)
		}
		body, err = io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		if err != nil {
			return nil, err
		}
	} else {
		var err error
		body, err = os.ReadFile(source)
		if err != nil {
			return nil, err
		}
	}
	return parsePriceFeed(body)
}

func parsePriceFeed(body []byte) (map[string]llmrec.Rate, error) {
	var openrouter struct {
		Data []catalogueModel `json:"data"`
	}
	if err := json.Unmarshal(body, &openrouter); err == nil && len(openrouter.Data) > 0 {
		out := map[string]llmrec.Rate{}
		for _, m := range openrouter.Data {
			rate := llmrec.Rate{
				InputPerM:     perTokenToPerMillion(m.Pricing.Prompt),
				OutputPerM:    perTokenToPerMillion(m.Pricing.Completion),
				CacheReadPerM: perTokenToPerMillion(m.Pricing.InputCacheRead),
			}
			if m.ID == "" || (rate.InputPerM == 0 && rate.OutputPerM == 0) {
				continue
			}
			out[m.ID] = rate
		}
		return out, nil
	}
	var litellm map[string]struct {
		Input      *float64 `json:"input_cost_per_token"`
		Output     *float64 `json:"output_cost_per_token"`
		CacheRead  *float64 `json:"cache_read_input_token_cost"`
		CacheWrite *float64 `json:"cache_creation_input_token_cost"`
	}
	if err := json.Unmarshal(body, &litellm); err != nil {
		return nil, fmt.Errorf("price feed is neither OpenRouter-shaped nor a LiteLLM price map: %w", err)
	}
	out := make(map[string]llmrec.Rate, len(litellm))
	for id, p := range litellm {
		rate := llmrec.Rate{
			InputPerM:      roundPerMillion(floatOf(p.Input)),
			OutputPerM:     roundPerMillion(floatOf(p.Output)),
			CacheReadPerM:  roundPerMillion(floatOf(p.CacheRead)),
			CacheWritePerM: roundPerMillion(floatOf(p.CacheWrite)),
		}
		if rate.InputPerM == 0 && rate.OutputPerM == 0 {
			continue // free / unpriced: unknown is honest, zero is a lie
		}
		out[id] = rate
	}
	return out, nil
}

func floatOf(v *float64) float64 {
	if v == nil || *v <= 0 {
		return 0
	}
	return *v
}

// roundPerMillion converts a per-token price to USD per million tokens without
// binary drift (1e-7/token must compare equal to 0.1 per million).
func roundPerMillion(perToken float64) float64 {
	if perToken <= 0 {
		return 0
	}
	return math.Round(perToken*1e6*1e9) / 1e9
}

// refreshPriceFeed installs the daily price feed and reprices calls recorded before
// the prices were known. Accounting only: an unpriced call is never treated as $0.
func (s *Server) refreshPriceFeed(ctx context.Context) {
	source := strings.TrimSpace(os.Getenv("OBSIDRA_LLM_PRICE_FEED"))
	if source == "" {
		source = defaultPriceFeedURL
	}
	rates, err := fetchPriceFeed(ctx, &http.Client{Timeout: 30 * time.Second}, source)
	if err != nil {
		log.Printf("[pricing] feed fetch failed for %s: %v", source, err)
		return
	}
	if len(rates) == 0 {
		return
	}
	llmrec.SetFeedRates(rates)
	log.Printf("[pricing] learned %d model prices from feed %s", len(rates), source)
	if pg := s.m.PG(); pg != nil {
		if n, err := llmrec.RepriceUnknown(pg, time.Now().AddDate(-1, 0, 0)); err != nil {
			log.Printf("[pricing] reprice history from feed failed: %v", err)
		} else if n > 0 {
			log.Printf("[pricing] repriced %d calls from the daily feed", n)
		}
	}
}

// startPriceFeedRefresh refreshes once at startup and then daily, so a price change
// is picked up without a deploy. One goroutine per process.
func (s *Server) startPriceFeedRefresh(ctx context.Context) {
	s.priceFeedOnce.Do(func() {
		go func() {
			s.refreshPriceFeed(ctx)
			ticker := time.NewTicker(24 * time.Hour)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					s.refreshPriceFeed(ctx)
				}
			}
		}()
	})
}

func perTokenToPerMillion(s string) float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || v <= 0 {
		return 0
	}
	return roundPerMillion(v)
}

// refreshModelPrices pulls the catalogue prices for one profile's provider and swaps
// them into llmrec. Called at startup and after a profile is saved: both are moments
// where the set of models in use can change, and it costs one HTTP request.
func (s *Server) refreshModelPrices(ctx context.Context, baseURL, apiKey string) {
	client := &http.Client{Timeout: 20 * time.Second}
	rates, err := fetchCatalogueRates(ctx, client, baseURL, apiKey)
	if err != nil {
		log.Printf("[pricing] catalogue fetch failed for %s: %v", baseURL, err)
		return
	}
	if len(rates) == 0 {
		return // no prices published: keep whatever table is already in place
	}
	llmrec.SetLearnedRatesWithSource(rates, "catalogue")
	log.Printf("[pricing] learned %d model prices from %s", len(rates), baseURL)
	// Calls recorded before this model had a price would stay "unknown" forever;
	// repricing the last 30 days keeps the spend figure complete without touching
	// provider-reported rows.
	if pg := s.m.PG(); pg != nil {
		if _, err := llmrec.RepriceUnknown(pg, time.Now().AddDate(0, 0, -30)); err != nil {
			log.Printf("[pricing] reprice history failed: %v", err)
		}
	}
}
