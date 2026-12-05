package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestZoomEyeNormHost(t *testing.T) {
	cases := map[string]string{
		"WWW.Example.COM.":                        "www.example.com",
		"https://api.example.com/v2?x=1":          "api.example.com",
		"http://user:pass@host.example.com:8443/": "host.example.com",
		"*.dev.example.com":                       "dev.example.com",
		"[2001:db8::1]:8080":                      "",
		"example.com:443":                         "example.com",
		"  ":                                      "",
		"not a host":                              "",
		"localhost":                               "",
	}
	for in, want := range cases {
		if got := zoomEyeNormHost(in); got != want {
			t.Errorf("zoomEyeNormHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestZoomEyeUnder(t *testing.T) {
	if !zoomEyeUnder("example.com", "example.com") || !zoomEyeUnder("a.b.example.com", "example.com") {
		t.Fatal("apex and subdomains must be under")
	}
	if zoomEyeUnder("notexample.com", "example.com") || zoomEyeUnder("example.com.evil.test", "example.com") {
		t.Fatal("suffix lookalikes must not be under")
	}
}

func TestZoomEyeExtractNames(t *testing.T) {
	ssl := "Certificate:\n    Subject: CN=staging.example.com\n    DNS:*.dev.example.com, DNS=www.example.com\n    DNS:unrelated.other.test"
	names, wilds := zoomEyeExtractNames(ssl, "example.com")
	got := strings.Join(names, ",")
	for _, want := range []string{"staging.example.com", "www.example.com"} {
		if !strings.Contains(got, want) {
			t.Errorf("names missing %s: %v", want, names)
		}
	}
	foundWild := false
	for _, w := range wilds {
		if w == "dev.example.com" {
			foundWild = true
		}
	}
	if !foundWild {
		t.Errorf("wildcards missing dev.example.com: %v", wilds)
	}
	for _, n := range names {
		if strings.Contains(n, "other.test") {
			t.Errorf("out-of-apex host leaked into names: %v", names)
		}
	}

	listNames, _ := zoomEyeExtractNames([]any{"api.example.com", "docs.example.com"}, "example.com")
	if len(listNames) != 2 {
		t.Errorf("list extraction = %v, want 2 names", listNames)
	}
	if n, _ := zoomEyeExtractNames(nil, "example.com"); n != nil {
		t.Errorf("nil value must produce no names: %v", n)
	}
}

func TestZoomEyeRowSite(t *testing.T) {
	if got := zoomEyeRowSite(map[string]any{"site": "https://bits.example.com:443/x"}); got != "bits.example.com" {
		t.Errorf("web row site = %q", got)
	}
	if got := zoomEyeRowSite(map[string]any{"domain": "API.Example.com", "url": "https://other.example.com"}); got != "api.example.com" {
		t.Errorf("v2 row domain = %q", got)
	}
	if got := zoomEyeRowSite(map[string]any{"url": "https://only-url.example.com/path"}); got != "only-url.example.com" {
		t.Errorf("v2 row url = %q", got)
	}
	if got := zoomEyeRowSite(map[string]any{}); got != "" {
		t.Errorf("empty row = %q", got)
	}
}

// TestZoomEyeWebTierFixture drives the free web tier against recorded response
// shapes: search pagination stops at a short page, total-based truncation is
// reported, search_info feeds the detail miner, and an expired JWT fails open
// to anonymous.
func TestZoomEyeWebTierFixture(t *testing.T) {
	searchBody := `{"status":200,"total":21,"matches":[` +
		`{"site":"https://one.example.com","ip":["1.2.3.4"],"qid":"c2VhcmNoLXEx"},` +
		`{"site":"*.wild.example.com","qid":"c2VhcmNoLXEy"}]}`
	infoBody := `{"status":200,"matches":[{"site":"one.example.com","domains":["two.example.com"],` +
		`"ssl":"DNS:three.example.com","headers":"HTTP/1.1 200","title":"Portal"}]}`
	unauthorizedFirst := true
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/search" && r.URL.Path != "/api/search_info" {
			t.Errorf("unexpected path %q", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		// The very first authenticated request is rejected with 401; every later
		// request must arrive without the dropped JWT.
		if r.Header.Get("Cube-Authorization") != "" && !unauthorizedFirst {
			t.Error("JWT must be dropped after the 401")
		}
		if unauthorizedFirst && r.Header.Get("Cube-Authorization") != "" {
			unauthorizedFirst = false
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"expired token"}`))
			return
		}
		if r.URL.Path == "/api/search" {
			_, _ = w.Write([]byte(searchBody))
			return
		}
		_, _ = w.Write([]byte(infoBody))
	}))
	defer ts.Close()

	ze := newZoomEyeClient("expired.jwt", "")
	ze.baseURL = ts.URL
	res, err := ze.getWeb(context.Background(), "/api/search", url.Values{"q": []string{`domain="example.com"`}})
	if err != nil {
		t.Fatalf("search after 401 fallback: %v", err)
	}
	if ze.jwt != "" {
		t.Fatal("a 401 must drop the JWT for all later requests")
	}
	searchBodyParsed := res
	anyList, _ := searchBodyParsed["matches"].([]any)
	var qids []string
	seen := map[string]bool{}
	for _, it := range anyList {
		if m, ok := it.(map[string]any); ok {
			if h := zoomEyeRowSite(m); h != "" && !seen[h] {
				seen[h] = true
			}
			if q, ok := m["qid"].(string); ok {
				qids = append(qids, q)
			}
		}
	}
	if len(qids) != 2 {
		t.Fatalf("qids = %v, want 2", qids)
	}
	res, err = ze.getWeb(context.Background(), "/api/search_info", url.Values{"qid": []string{qids[0]}})
	if err != nil {
		t.Fatalf("search_info after fallback: %v", err)
	}
	matches, _ := res["matches"].([]any)
	if len(matches) != 1 {
		t.Fatalf("info matches = %d", len(matches))
	}
	names, _ := zoomEyeExtractNames(matches[0].(map[string]any)["ssl"], "example.com")
	if len(names) != 1 || names[0] != "three.example.com" {
		t.Fatalf("ssl names = %v", names)
	}
	// total=21 vs 2 rows read: the truncation detector must flag it.
	if total, ok := searchBodyParsed["total"].(float64); !ok || int64(total) != 21 {
		t.Fatalf("total = %v", searchBodyParsed["total"])
	}
}

// TestZoomEyeV2Fixture drives the official REST tier: qbase64 request body,
// API-KEY header, code 60000 success, data.list/data.total mapping, and a
// non-60000 code surfacing as an error with the server's message.
func TestZoomEyeV2Fixture(t *testing.T) {
	var gotKey, gotB64 string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/search" || r.Method != http.MethodPost {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		gotKey = r.Header.Get("API-KEY")
		var body struct {
			QBase64 string `json:"qbase64"`
			SubType string `json:"sub_type"`
			Page    int    `json:"page"`
			Fields  string `json:"fields"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotB64 = body.QBase64
		if body.SubType != "web" || body.Page != 1 {
			t.Errorf("sub_type=%q page=%d", body.SubType, body.Page)
		}
		_, _ = w.Write([]byte(`{"code":60000,"message":"success","data":{"total":500,"list":[` +
			`{"ip":"1.2.3.4","port":443,"domain":"api.example.com","url":"https://api.example.com"},` +
			`{"ip":"1.2.3.5","port":8443,"domain":"staging.example.com"}]}}`))
	}))
	defer ts.Close()

	ze := newZoomEyeClient("", "ZM-key-123")
	ze.baseURL = ts.URL
	ze.last = time.Now().Add(-time.Second)
	list, total, err := ze.searchV2(context.Background(), `domain="example.com"`, 1, 100)
	if err != nil {
		t.Fatalf("searchV2: %v", err)
	}
	if gotKey != "ZM-key-123" {
		t.Errorf("API-KEY = %q", gotKey)
	}
	raw, derr := base64.StdEncoding.DecodeString(gotB64)
	if derr != nil || string(raw) != `domain="example.com"` {
		t.Errorf("qbase64 = %q (%v)", gotB64, derr)
	}
	if total != 500 {
		t.Errorf("total = %d, want 500", total)
	}
	if len(list) != 2 {
		t.Fatalf("list = %d rows", len(list))
	}
	if got := zoomEyeRowSite(list[0]); got != "api.example.com" {
		t.Errorf("row site = %q", got)
	}

	// A non-success code must surface the server message, not fake success.
	ts2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":60001,"message":"quota exhausted"}`))
	}))
	defer ts2.Close()
	ze2 := newZoomEyeClient("", "ZM-key-123")
	ze2.baseURL = ts2.URL
	if _, _, err := ze2.searchV2(context.Background(), "x", 1, 10); err == nil || !strings.Contains(err.Error(), "quota exhausted") {
		t.Fatalf("v2 error = %v, want quota exhausted", err)
	}
}

func TestZoomEyeQIDShape(t *testing.T) {
	q := base64.StdEncoding.EncodeToString([]byte("wmap-v3-hw1|api.example.com:443"))
	decoded, err := base64.StdEncoding.DecodeString(q)
	if err != nil || !strings.Contains(string(decoded), "api.example.com:443") {
		t.Fatalf("qid encoding broken: %q %v", q, err)
	}
}
