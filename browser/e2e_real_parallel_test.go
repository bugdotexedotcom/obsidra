package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"obsidra/db"
)

// TestLiveObscuraParallelLeases proves the "parallel profiles do not collide"
// acceptance bullet against REAL engines instead of the fakes: two Obscura
// containers, two leases, driven concurrently. Each session must reach only its
// own endpoint and see only its own page - a shared endpoint or profile would
// show up as one session reading the other's page.
//
// Opt-in: set OBSIDRA_BROWSER_LIVE_ENDPOINTS to a comma-separated list of two
// endpoints and OBSIDRA_BROWSER_LIVE_TOKENS to their bearers (same order), plus
// OBSIDRA_BROWSER_LIVE_PAGES to two distinct pages.
func TestLiveObscuraParallelLeases(t *testing.T) {
	endpoints := splitList(os.Getenv("OBSIDRA_BROWSER_LIVE_ENDPOINTS"))
	tokens := splitList(os.Getenv("OBSIDRA_BROWSER_LIVE_TOKENS"))
	pages := splitList(os.Getenv("OBSIDRA_BROWSER_LIVE_PAGES"))
	if len(endpoints) < 2 || len(tokens) < 2 || len(pages) < 2 {
		t.Skip("set OBSIDRA_BROWSER_LIVE_ENDPOINTS, OBSIDRA_BROWSER_LIVE_TOKENS and OBSIDRA_BROWSER_LIVE_PAGES (two entries each) to run against real engines")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	type engine struct {
		endpoint string
		token    string
		page     string
		lease    db.BrowserLease
		session  Session
	}
	engines := []engine{
		{endpoint: endpoints[0], token: tokens[0], page: pages[0], lease: newBrowserTestLease(t)},
		{endpoint: endpoints[1], token: tokens[1], page: pages[1], lease: newBrowserTestLease(t)},
	}

	// Start both sessions concurrently: parallel leases must not serialise or
	// collide on a shared endpoint.
	var wg sync.WaitGroup
	errs := make([]error, len(engines))
	for i := range engines {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			backend, err := NewObscuraCDP(engines[i].endpoint)
			if err != nil {
				errs[i] = err
				return
			}
			session, err := backend.Start(ctx, SessionConfig{
				Lease:     engines[i].lease,
				BearerCDP: engines[i].token,
				UA:        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
			})
			if err != nil {
				errs[i] = fmt.Errorf("engine %d start: %w", i, err)
				return
			}
			engines[i].session = session
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatalf("%v", err)
		}
	}
	t.Cleanup(func() {
		for i := range engines {
			if engines[i].session != nil {
				_ = engines[i].session.Close(context.Background())
			}
		}
	})

	// Navigate both concurrently, then read back what each session sees.
	var navWG sync.WaitGroup
	for i := range engines {
		navWG.Add(1)
		go func(i int) {
			defer navWG.Done()
			if err := engines[i].session.Navigate(ctx, engines[i].page); err != nil {
				errs[i] = fmt.Errorf("engine %d navigate: %w", i, err)
			}
		}(i)
	}
	navWG.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatalf("%v", err)
		}
	}

	for i := range engines {
		raw, err := engines[i].session.Evaluate(ctx, `location.href + "|" + document.title`)
		if err != nil {
			t.Fatalf("engine %d evaluate: %v", i, err)
		}
		var seen string
		if err := json.Unmarshal(raw, &seen); err != nil {
			t.Fatalf("engine %d probe %s: %v", i, raw, err)
		}
		if !strings.Contains(seen, strings.TrimPrefix(engines[i].page, "http://")) {
			t.Fatalf("engine %d sees %q, want its own page %q (parallel leases collided)", i, seen, engines[i].page)
		}
		for j := range engines {
			if i != j && strings.Contains(seen, strings.TrimPrefix(engines[j].page, "http://")) {
				t.Fatalf("engine %d sees engine %d's page (%q): the leases shared a browser", i, j, seen)
			}
		}
	}
}

func splitList(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
