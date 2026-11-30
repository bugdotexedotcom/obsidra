package agent

import (
	"context"
	"strings"
	"testing"
)

// TestMineSurfaceMinesBundles: one in-scope page, two bundles (one on a dependency
// host), routes extracted and grouped per bundle host.
func TestMineSurfaceMinesBundles(t *testing.T) {
	page := `https://cert-api.portal.example.test/sdk/index.html`
	files := map[string][3]string{
		page: {"200", `text/html; charset=utf-8`, `<html><head>
<script src="/sdk/main.f6aaaf92.js"></script>
<script src="https://cdn.example.test/app.js"></script>
</head></html>`},
		"https://cert-api.portal.example.test/sdk/main.f6aaaf92.js": {"200", "application/javascript", `fetch('/mfa/api/profile'); axios.get("/router/api/kiosks");`},
		"https://cdn.example.test/app.js":                           {"200", "application/javascript", `x('/api/v1/patrons');`},
	}
	fetch := func(_ context.Context, u string) (int, string, []byte, error) {
		f, ok := files[u]
		if !ok {
			return 404, "text/plain", nil, nil
		}
		if f[0] == "404" {
			return 404, f[1], []byte(f[2]), nil
		}
		return 200, f[1], []byte(f[2]), nil
	}
	summary, groups, err := mineSurface(context.Background(), page, 12, fetch, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if summary.BundlesFetched != 2 || summary.RoutesFound != 3 {
		t.Fatalf("summary = %+v", summary)
	}
	got := map[string][]string{}
	for _, g := range groups {
		got[g.Host] = g.Routes
	}
	if len(got["cert-api.portal.example.test"]) != 2 || len(got["cdn.example.test"]) != 1 {
		t.Fatalf("groups = %#v", got)
	}
}

// TestMineSurfaceRespectsScope: out-of-scope page host is refused; an out-of-scope
// script host is skipped rather than fetched.
func TestMineSurfaceRespectsScope(t *testing.T) {
	fetch := func(_ context.Context, u string) (int, string, []byte, error) {
		if strings.Contains(u, "index") {
			return 200, "text/html", []byte(`<script src="https://evil.example.test/x.js"></script><script src="/ok.js"></script>`), nil
		}
		return 200, "application/javascript", []byte(`fetch('/api/v1/ok')`), nil
	}
	allow := func(host string) bool { return host != "evil.example.test" }
	summary, groups, err := mineSurface(context.Background(), "https://cert.example.test/index.html", 5, fetch, allow)
	if err != nil {
		t.Fatal(err)
	}
	if len(summary.Skipped) != 1 || !strings.Contains(summary.Skipped[0], "evil.example.test") {
		t.Fatalf("skipped = %v", summary.Skipped)
	}
	if len(groups) != 1 || groups[0].Host != "cert.example.test" {
		t.Fatalf("groups = %#v", groups)
	}
	if _, _, err := mineSurface(context.Background(), "https://out.example.test/", 5, fetch, allow); err == nil {
		t.Fatal("out-of-scope page must be refused")
	}
}
