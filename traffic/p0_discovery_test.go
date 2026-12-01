package traffic

import (
	"context"
	"strings"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// TestNextExchangeIDsUnique pins the capture-integrity requirement: exchange ids
// generated in the same clock tick must never collide. The old "%d-%04d" scheme
// wrapped at 10,000 writes per second and could collide after a restart.
func TestNextExchangeIDsUnique(t *testing.T) {
	now := time.Unix(1700000000, 123)
	seen := make(map[string]bool, 20000)
	for i := 0; i < 20000; i++ {
		id := nextExchangeID(now)
		if seen[id] {
			t.Fatalf("duplicate exchange id %q at iteration %d", id, i)
		}
		seen[id] = true
	}
}

// TestCapturedEndpointsExtractsQueryParams covers the discovery-promotion input:
// captured URLs with query strings become deduplicated endpoints whose parameter
// names survive, while query values are not persisted and static assets are ignored.
func TestCapturedEndpointsExtractsQueryParams(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("api.example.com", "GET", "/v1/orders?user_id=1&status=open", nil, []byte(`{}`)))
	tr.record(newFlow("api.example.com", "GET", "/v1/orders?user_id=2&status=closed", nil, []byte(`{}`)))
	tr.record(newFlow("api.example.com", "POST", "/v1/login?next=%2Faccount", []byte(`{}`), []byte(`{}`)))
	tr.record(newFlow("cdn.example.com", "GET", "/static/logo.png?cache=1", nil, []byte("png"), withRespType("image/png")))

	got, err := tr.CapturedEndpoints(context.Background(), time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("captured endpoints = %d (%+v), want 2 (deduplicated GET + POST; static image excluded)", len(got), got)
	}
	byMethodPath := map[string]CapturedEndpoint{}
	for _, e := range got {
		byMethodPath[e.Method+" "+e.URL] = e
	}
	get := byMethodPath["GET https://api.example.com/v1/orders"]
	if get.URL == "" {
		// the synthetic flows use http; accept the parsed scheme but assert no query
		get = byMethodPath["GET http://api.example.com/v1/orders"]
	}
	if get.URL == "" {
		t.Fatalf("GET /v1/orders missing from %+v", got)
	}
	if len(get.Params) != 2 {
		t.Fatalf("GET params = %+v, want user_id and status", get.Params)
	}
	for _, p := range get.Params {
		if p["location"] != "query" {
			t.Fatalf("param %+v location != query", p)
		}
	}
	tr.record(newFlow("api.example.com", "GET", "/v1/orders/12345?user_id=3", nil, []byte(`{}`)))
	got2, err := tr.CapturedEndpoints(context.Background(), time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	foundTemplate := false
	for _, e := range got2 {
		if e.URL == "http://api.example.com/v1/orders/{id}" {
			foundTemplate = true
		}
		if strings.Contains(e.URL, "12345") {
			t.Fatalf("dynamic path segment leaked into endpoint: %+v", e)
		}
	}
	if !foundTemplate {
		t.Fatalf("dynamic route was not normalized to /v1/orders/{id}: %+v", got2)
	}
	post := byMethodPath["POST http://api.example.com/v1/login"]
	if post.URL == "" || len(post.Params) != 1 {
		t.Fatalf("POST candidate = %+v, want one `next` query param", post)
	}
	for _, e := range got {
		if e.Host == "cdn.example.com" {
			t.Fatalf("static image was promoted: %+v", e)
		}
	}
}

// TestRecordingHealthSurfacesFailures pins that a capture failure is observable
// instead of only being logged. The recorder must expose a degraded state that the
// evidence-health endpoint and agents can consume.
func TestRecordingHealthSurfacesFailures(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("api.example.com", "GET", "/ok", nil, []byte(`{}`)))
	if h := tr.RecordingHealth(); h.Failures != 0 || h.LastRecordAt == 0 {
		t.Fatalf("healthy recorder = %+v, want zero failures and a last-record timestamp", h)
	}
	if err := tr.DB().Close(); err != nil {
		t.Fatal(err)
	}
	tr.record(newFlow("api.example.com", "GET", "/broken", nil, []byte(`{}`)))
	h := tr.RecordingHealth()
	if h.Failures == 0 || h.LastError == "" || h.LastErrorAt == 0 {
		t.Fatalf("degraded recorder = %+v, want failures/last error/time", h)
	}
}

// TestCapturedEndpointsIncludesPathOnlyRoutes covers the second half of surface
// discovery: parameter-free REST/API routes observed in traffic are still surface,
// not only URLs carrying a query string.
func TestCapturedEndpointsIncludesPathOnlyRoutes(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("api.example.com", "GET", "/v1/health", nil, []byte(`{}`)))
	tr.record(newFlow("api.example.com", "GET", "/v1/users/999", nil, []byte(`{}`)))
	tr.record(newFlow("cdn.example.com", "GET", "/static/logo.png", nil, []byte("png"), withRespType("image/png")))

	got, err := tr.CapturedEndpoints(context.Background(), time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, e := range got {
		found[e.URL] = true
		if len(e.Params) != 0 {
			t.Fatalf("path-only route %q got params %+v", e.URL, e.Params)
		}
	}
	if !found["http://api.example.com/v1/health"] {
		t.Fatalf("path-only route missing: %+v", got)
	}
	if !found["http://api.example.com/v1/users/{id}"] {
		t.Fatalf("templated path-only route missing: %+v", got)
	}
	if found["http://cdn.example.com/static/logo.png"] {
		t.Fatalf("static path-only asset was promoted: %+v", got)
	}
}

// TestCapturedEndpointsKeepsPluginSlugsAndDropsChallengeNoise protects surface
// quality: long page slug segments are not random session tokens, while CDN bot
// challenge paths are never target surface.
func TestCapturedEndpointsKeepsPluginSlugsAndDropsChallengeNoise(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("shop.example.com", "GET", "/wp-content/plugins/usdt-trc20-gateway-for-woocommerce/pay.php", nil, []byte(`{}`)))
	tr.record(newFlow("shop.example.com", "GET", "/cdn-cgi/challenge-platform/h/g/fo/123456:123456:AbCdEf%7Bhex%7D/x", nil, []byte(`{}`)))
	got, err := tr.CapturedEndpoints(context.Background(), time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	var plugin, challenge bool
	for _, e := range got {
		if e.URL == "http://shop.example.com/wp-content/plugins/usdt-trc20-gateway-for-woocommerce/pay.php" {
			plugin = true
		}
		if strings.Contains(e.URL, "cdn-cgi") || strings.Contains(e.URL, "challenge-platform") {
			challenge = true
		}
	}
	if !plugin {
		t.Fatalf("plugin slug lost to token normalisation: %+v", got)
	}
	if challenge {
		t.Fatalf("CDN challenge route promoted: %+v", got)
	}
}

func TestCapturedEndpointsExtractsJSONAndFormBodyParams(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow(
		"api.example.com",
		"POST",
		"/v1/transfer",
		[]byte(`{"amount":100,"recipient":{"account_id":"acc_2"}}`),
		[]byte(`{"ok":true}`),
	))
	tr.record(newFlow(
		"api.example.com",
		"POST",
		"/v1/profile",
		[]byte("display_name=alice&bio=researcher"),
		[]byte(`{"ok":true}`),
		func(f *mproxy.Flow) {
			f.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		},
	))

	got, err := tr.CapturedEndpoints(context.Background(), time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	byURL := map[string]CapturedEndpoint{}
	for _, e := range got {
		byURL[e.URL] = e
	}

	transfer, ok := byURL["http://api.example.com/v1/transfer"]
	if !ok {
		t.Fatalf("POST /v1/transfer missing from %+v", got)
	}
	jsonParams := map[string]string{}
	for _, p := range transfer.Params {
		jsonParams[p["name"].(string)] = p["location"].(string)
	}
	if jsonParams["amount"] != "json" || jsonParams["recipient.account_id"] != "json" {
		t.Fatalf("POST /v1/transfer params = %+v, want json params amount and recipient.account_id", transfer.Params)
	}

	profile, ok := byURL["http://api.example.com/v1/profile"]
	if !ok {
		t.Fatalf("POST /v1/profile missing from %+v", got)
	}
	formParams := map[string]string{}
	for _, p := range profile.Params {
		formParams[p["name"].(string)] = p["location"].(string)
	}
	if formParams["display_name"] != "form" || formParams["bio"] != "form" {
		t.Fatalf("POST /v1/profile params = %+v, want form params display_name and bio", profile.Params)
	}
}

func TestCapturedEndpointsSkips404And500FuzzMissesAndDoesNotPercentEncodeTemplateBraces(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("api.example.com", "GET", "/property/edinburgh-flat/12345", nil, []byte(`{"ok":true}`)))
	tr.record(newFlow("api.example.com", "GET", "/.git/HEAD", nil, []byte(`not found`), func(f *mproxy.Flow) {
		f.Response.StatusCode = 404
	}))
	tr.record(newFlow("api.example.com", "GET", "/nonexistent-ffuf-probe", nil, []byte(`not found`), func(f *mproxy.Flow) {
		f.Response.StatusCode = 404
	}))
	tr.record(newFlow("api.example.com", "GET", "/server-crash", nil, []byte(`error`), func(f *mproxy.Flow) {
		f.Response.StatusCode = 500
	}))

	got, err := tr.CapturedEndpoints(context.Background(), time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range got {
		if strings.Contains(e.URL, "%7B") || strings.Contains(e.URL, "%7D") {
			t.Fatalf("endpoint URL percent-encoded template braces: %q", e.URL)
		}
		if strings.Contains(e.URL, ".git/HEAD") || strings.Contains(e.URL, "nonexistent-ffuf-probe") || strings.Contains(e.URL, "server-crash") {
			t.Fatalf("CapturedEndpoints promoted a 404/500 fuzz miss into endpoint assets: %+v", e)
		}
	}
	if len(got) != 1 || got[0].URL != "http://api.example.com/property/edinburgh-flat/{id}" {
		t.Fatalf("got endpoints = %+v, want only http://api.example.com/property/edinburgh-flat/{id}", got)
	}
}
