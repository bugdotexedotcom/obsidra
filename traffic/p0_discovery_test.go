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

func TestCapturedEndpointsExtractsSecurityHeadersGraphQLArgsAndMultipartFields(t *testing.T) {
	tr, _ := openTraffic(t)

	// 1. Custom tenant/auth header on GET route.
	tr.record(newFlow("api.example.com", "GET", "/v2/orders", nil, []byte(`{"orders":[]}`), func(f *mproxy.Flow) {
		f.Request.Header.Set("X-Tenant-ID", "tenant-42")
		f.Request.Header.Set("X-API-Key", "secret-key-should-not-leak")
		f.Request.Header.Set("User-Agent", "Mozilla/5.0")
	}))

	// 2. GraphQL POST with operationName + variables.
	gqlBody := []byte(`{"operationName":"updateInvoice","query":"mutation updateInvoice($invoiceId: ID!, $amount: Int!) { updateInvoice(id:$invoiceId, amount:$amount) { ok } }","variables":{"invoiceId":"inv_9","amount":1}}`)
	tr.record(newFlow("api.example.com", "POST", "/graphql", gqlBody, []byte(`{"data":{"updateInvoice":{"ok":true}}}`), func(f *mproxy.Flow) {
		f.Request.Header.Set("Content-Type", "application/json")
	}))

	// 3. Multipart upload with form-data field names.
	mpBody := []byte("--bound123\r\nContent-Disposition: form-data; name=\"target_folder\"\r\n\r\n../etc\r\n--bound123\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.svg\"\r\nContent-Type: image/svg+xml\r\n\r\n<svg/>\r\n--bound123--\r\n")
	tr.record(newFlow("api.example.com", "POST", "/v2/upload", mpBody, []byte(`{"ok":true}`), func(f *mproxy.Flow) {
		f.Request.Header.Set("Content-Type", "multipart/form-data; boundary=bound123")
	}))

	got, err := tr.CapturedEndpoints(context.Background(), time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]CapturedEndpoint{}
	for _, e := range got {
		byKey[e.Method+" "+e.URL] = e
	}
	hasParam := func(ep CapturedEndpoint, name, loc string) bool {
		for _, p := range ep.Params {
			pn, _ := p["name"].(string)
			if strings.EqualFold(pn, name) && p["location"] == loc {
				return true
			}
		}
		return false
	}

	orders := byKey["GET http://api.example.com/v2/orders"]
	if !hasParam(orders, "X-Tenant-ID", "header") || !hasParam(orders, "X-API-Key", "header") {
		t.Fatalf("GET /v2/orders missing security headers: %+v", orders.Params)
	}
	if hasParam(orders, "User-Agent", "header") {
		t.Fatalf("ordinary User-Agent header must not pollute header inputs: %+v", orders.Params)
	}

	gql := byKey["POST http://api.example.com/graphql"]
	if !hasParam(gql, "updateInvoice.invoiceId", "graphql_arg") || !hasParam(gql, "updateInvoice.amount", "graphql_arg") {
		t.Fatalf("POST /graphql missing graphql_arg inputs: %+v", gql.Params)
	}

	up := byKey["POST http://api.example.com/v2/upload"]
	if !hasParam(up, "target_folder", "multipart") || !hasParam(up, "avatar", "multipart") {
		t.Fatalf("POST /v2/upload missing multipart field inputs: %+v", up.Params)
	}
}

func TestCapturedEndpointsInfersRealAuthSchemeAndIgnoresTrackingCookies(t *testing.T) {
	tr, _ := openTraffic(t)

	// 1. Public marketing page with only GA + Incapsula + Cloudflare bot cookies -> "none".
	tr.record(newFlow("www.example.com", "GET", "/about", nil, []byte(`<html>hi</html>`), func(f *mproxy.Flow) {
		f.Request.Header.Set("Cookie", "_ga=GA1.2.123; visid_incap_999=abc; __cf_bm=xyz; OptanonConsent=isGpcEnabled=0")
	}))

	// 2. Bearer API route -> "bearer".
	tr.record(newFlow("api.example.com", "GET", "/v1/me", nil, []byte(`{"id":1}`), func(f *mproxy.Flow) {
		f.Request.Header.Set("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig")
	}))

	// 3. Session cookie route -> "cookie".
	tr.record(newFlow("portal.example.com", "GET", "/dashboard", nil, []byte(`<html>ok</html>`), func(f *mproxy.Flow) {
		f.Request.Header.Set("Cookie", "_ga=GA1.2.1; JSESSIONID=9F8A7B6C")
	}))

	// 4. API key + bearer on same route -> "multi".
	tr.record(newFlow("gw.example.com", "POST", "/v2/transfer", []byte(`{"amt":10}`), []byte(`{"ok":true}`), func(f *mproxy.Flow) {
		f.Request.Header.Set("Content-Type", "application/json")
		f.Request.Header.Set("Authorization", "Bearer tok123")
		f.Request.Header.Set("Ocp-Apim-Subscription-Key", "sub-key-1")
	}))

	got, err := tr.CapturedEndpoints(context.Background(), time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]CapturedEndpoint{}
	for _, e := range got {
		byKey[e.Method+" "+e.URL] = e
	}

	if gotScheme := byKey["GET http://www.example.com/about"].AuthScheme; gotScheme != "none" {
		t.Fatalf("tracking-cookie marketing page auth_scheme = %q, want \"none\"", gotScheme)
	}
	if gotScheme := byKey["GET http://api.example.com/v1/me"].AuthScheme; gotScheme != "bearer" {
		t.Fatalf("bearer route auth_scheme = %q, want \"bearer\"", gotScheme)
	}
	if gotScheme := byKey["GET http://portal.example.com/dashboard"].AuthScheme; gotScheme != "cookie" {
		t.Fatalf("session cookie route auth_scheme = %q, want \"cookie\"", gotScheme)
	}
	if gotScheme := byKey["POST http://gw.example.com/v2/transfer"].AuthScheme; gotScheme != "multi" {
		t.Fatalf("bearer+api_key route auth_scheme = %q, want \"multi\"", gotScheme)
	}
}
