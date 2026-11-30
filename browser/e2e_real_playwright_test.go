package browser

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLivePlaywrightMCPAgainstRealEngine proves the Playwright backend against a
// REAL playwright-mcp server instead of the scripted fake the unit tests use -
// the same gap the Obscura live test closes on the CDP side. It is opt-in because
// it needs a running engine:
//
//	docker run -d --name obsidra-live-pw --network obsidra_default \
//	  obsidra:local playwright-mcp --port 8931 --host 0.0.0.0 --headless --no-sandbox
//	OBSIDRA_BROWSER_LIVE_PW_ENDPOINT=http://obsidra-live-pw:8931 \
//	OBSIDRA_BROWSER_LIVE_PW_PAGE=http://<fixture>:8080/page.html \
//	/tmp/rr2-go.sh ... test ./browser -run TestLivePlaywrightMCPAgainstRealEngine -v
//
// Without the environment set, the test skips.
func TestLivePlaywrightMCPAgainstRealEngine(t *testing.T) {
	endpoint := strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_LIVE_PW_ENDPOINT"))
	page := strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_LIVE_PW_PAGE"))
	if endpoint == "" || page == "" {
		t.Skip("set OBSIDRA_BROWSER_LIVE_PW_ENDPOINT and OBSIDRA_BROWSER_LIVE_PW_PAGE to run against a real Playwright MCP server")
	}
	// The engine writes screenshots into its own working directory. A local
	// engine shares this filesystem, so a temp dir works; a containerised engine
	// needs a directory mounted into both, supplied by the caller.
	workspace := strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_LIVE_PW_WORKSPACE"))
	if workspace == "" {
		workspace = t.TempDir()
	} else if info, err := os.Stat(workspace); err != nil || !info.IsDir() {
		t.Fatalf("OBSIDRA_BROWSER_LIVE_PW_WORKSPACE must be an existing directory: %v", err)
	}
	backend, err := NewPlaywrightMCP(endpoint, workspace)
	if err != nil {
		t.Fatalf("backend: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	lease := newBrowserTestLease(t)
	cfg := SessionConfig{
		Lease: lease,
		UA:    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
	}
	session, err := backend.Start(ctx, cfg)
	if err != nil {
		t.Fatalf("start against the real Playwright MCP server: %v", err)
	}
	defer func() { _ = session.Close(context.Background()) }()

	if !session.Capabilities().StorageState {
		t.Log("the served tool list does not advertise storage state; continuing (capabilities are honest, not required here)")
	}
	if err := session.Navigate(ctx, page); err != nil {
		t.Fatalf("navigate to %s: %v", page, err)
	}

	// The engine must have rendered the page and run its own script.
	rendered, err := session.Evaluate(ctx, `document.title + "|" + (document.body ? document.body.dataset.runtime : "")`)
	if err != nil {
		t.Fatalf("render probe: %v", err)
	}
	if !strings.Contains(string(rendered), "rendered") {
		t.Fatalf("the page's own script did not run; probe = %s", rendered)
	}

	// The identity the lease configured must be what the page sees.
	raw, err := session.Evaluate(ctx, identityProbeExpression)
	if err != nil {
		t.Fatalf("identity probe: %v", err)
	}
	probe := map[string]any{}
	if err := json.Unmarshal(raw, &probe); err != nil {
		t.Fatalf("decode probe %s: %v", raw, err)
	}
	if ua, _ := probe["userAgent"].(string); ua != cfg.UA {
		t.Fatalf("engine wire UA = %q, want the configured policy %q", ua, cfg.UA)
	}
	if webdriver, ok := probe["webdriver"].(bool); ok && webdriver {
		t.Fatalf("navigator.webdriver is true on the real engine: %v", probe)
	}

	// A screenshot must come back as a real file artifact, not inline base64.
	shot, err := session.Screenshot(ctx, ScreenshotOptions{FullPage: true})
	if err != nil {
		t.Fatalf("screenshot: %v", err)
	}
	if shot.SHA256 == "" || shot.MIME != "image/png" || shot.Path == "" {
		t.Fatalf("screenshot artifact = %+v", shot)
	}
	if info, err := os.Stat(shot.Path); err != nil || info.Size() == 0 {
		t.Fatalf("screenshot file is missing or empty: %v", err)
	}
}
