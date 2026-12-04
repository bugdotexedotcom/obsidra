package agent

import (
	"context"
	"strings"
	"testing"
)

func TestMineSurfaceFollowsLazyChunksAndSourceMaps(t *testing.T) {
	pages := map[string]struct {
		ct   string
		body string
	}{
		"https://app.example.com/": {
			ct:   "text/html",
			body: `<html><script src="/static/main.js"></script></html>`,
		},
		"https://app.example.com/static/main.js": {
			ct:   "application/javascript",
			body: `import("./admin-chunk.js"); fetch("/api/v1/me"); //# sourceMappingURL=main.js.map`,
		},
		"https://app.example.com/static/admin-chunk.js": {
			ct:   "application/javascript",
			body: `fetch("/api/v1/admin/export", {method:"POST", body: JSON.stringify({tenant_id: id})});`,
		},
		"https://app.example.com/static/main.js.map": {
			ct:   "application/json",
			body: `{"version":3,"sources":["src/internal.ts"],"sourcesContent":["axios.delete('/api/v1/internal/audit-log')"]}`,
		},
	}

	fetch := func(_ context.Context, rawURL string) (int, string, []byte, error) {
		p, ok := pages[rawURL]
		if !ok {
			return 404, "text/plain", nil, nil
		}
		return 200, p.ct, []byte(p.body), nil
	}
	allow := func(host string) bool { return host == "app.example.com" }

	sum, groups, err := mineSurface(context.Background(), "https://app.example.com/", 12, fetch, allow)
	if err != nil {
		t.Fatalf("mineSurface: %v", err)
	}
	if sum.BundlesFetched < 2 {
		t.Fatalf("expected lazy chunk to be fetched (BundlesFetched=%d, want >=2)", sum.BundlesFetched)
	}
	foundAdmin := false
	foundSourceMapRoute := false
	for _, g := range groups {
		for _, sp := range g.Specs {
			if sp.Path == "/api/v1/admin/export" && sp.Method == "POST" {
				foundAdmin = true
			}
			if sp.Path == "/api/v1/internal/audit-log" && sp.Method == "DELETE" {
				foundSourceMapRoute = true
			}
		}
	}
	if !foundAdmin {
		t.Fatalf("mineSurface missed lazy chunk route POST /api/v1/admin/export; groups=%+v", groups)
	}
	if !foundSourceMapRoute {
		t.Fatalf("mineSurface missed sourcemap sourcesContent route DELETE /api/v1/internal/audit-log; groups=%+v", groups)
	}
}

func TestRenderWorkerJSDossierBlockFormatsFirstPartySinksAndDeepRE(t *testing.T) {
	items := []JSDossierEntry{
		{
			FileID:        42,
			URL:           "https://app.example.com/static/admin.js",
			DeepRESummary: "Admin SPA bundle checks role==='staff' client-side before calling /api/v2/admin/roles",
			Sinks:         []string{"postMessage-wildcard", "graphql-operation: updateRole"},
			SecretKinds:   []string{"stripe-key"},
		},
	}
	block := RenderWorkerJSDossierBlock(items)
	for _, want := range []string{
		"First-party JS intelligence",
		"file_id=42",
		"admin.js",
		"postMessage-wildcard",
		"client-side before calling /api/v2/admin/roles",
		"js_read",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("JS dossier block missing %q:\n%s", want, block)
		}
	}
	if len(block) > 1800 {
		t.Fatalf("JS dossier block too large (%d chars)", len(block))
	}
	if empty := RenderWorkerJSDossierBlock(nil); empty != "" {
		t.Fatalf("expected empty block for nil entries, got %q", empty)
	}
}
