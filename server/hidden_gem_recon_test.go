package server

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestShodanFaviconMMH3MatchesPythonReferenceVector(t *testing.T) {
	// Standard MurmurHash3 x86_32 vector: mmh3("hello", 0) == 0x248bfa47 (613153351)
	if got := murmurHash3_32([]byte("hello"), 0); got != 0x248bfa47 {
		t.Fatalf("murmurHash3_32(\"hello\") = 0x%x, want 0x248bfa47", got)
	}
	// Shodan/FOFA base64+newline favicon hash: mmh3(codecs.encode(b"hello", "base64")) == 1155597304
	if gotHello := shodanFaviconMMH3([]byte("hello")); gotHello != 1155597304 {
		t.Fatalf("shodanFaviconMMH3(\"hello\") = %d, want 1155597304", gotHello)
	}
}

func TestFilterWildcardDNSRecordsStripsWildcardsAndFlagsDanglingCNAME(t *testing.T) {
	wildcardIPs := map[string]bool{"198.51.100.99": true}
	records := []dnsxRecord{
		{Host: "wc1.target.test", A: []string{"198.51.100.99"}},
		{Host: "stg-api.target.test", A: []string{"203.0.113.42"}},
		{Host: "old-docs.target.test", CNAME: []string{"abandoned-bucket.s3.amazonaws.com"}},
	}
	live, dangling, dropped := filterWildcardDNSRecords(records, wildcardIPs)
	if dropped != 1 {
		t.Fatalf("expected 1 wildcard host dropped, got %d", dropped)
	}
	if len(live) != 1 || live[0].Host != "stg-api.target.test" {
		t.Fatalf("unexpected live hosts: %+v", live)
	}
	if len(dangling) != 1 || dangling[0].Host != "old-docs.target.test" || dangling[0].Provider != "s3.amazonaws.com" {
		t.Fatalf("expected dangling s3 CNAME takeover hit, got %+v", dangling)
	}
}

func TestVhostBaselineCalibrationFiltersDefaultAndCatchesHiddenAdminVhost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "admin.example.test" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("<html><title>Internal Admin Portal</title><form action='/admin/login'></form></html>"))
			return
		}
		w.WriteHeader(404)
		_, _ = w.Write([]byte("default nginx 404 not found"))
	}))
	defer srv.Close()

	client := srv.Client()
	b1, _, err := probeVhostOne(context.Background(), client, srv.URL, "random-canary-1.example.test", "TestUA (bugdotexe)")
	if err != nil {
		t.Fatal(err)
	}
	b2, _, err := probeVhostOne(context.Background(), client, srv.URL, "random-canary-2.example.test", "TestUA (bugdotexe)")
	if err != nil {
		t.Fatal(err)
	}
	baselines := []vhostProbeFingerprint{b1, b2}

	fpNoise, _, _ := probeVhostOne(context.Background(), client, srv.URL, "nope.example.test", "TestUA (bugdotexe)")
	if vhostDiffersFromBaseline(fpNoise, baselines) {
		t.Fatalf("default 404 vhost should match baseline")
	}
	fpAdmin, _, _ := probeVhostOne(context.Background(), client, srv.URL, "admin.example.test", "TestUA (bugdotexe)")
	if !vhostDiffersFromBaseline(fpAdmin, baselines) {
		t.Fatalf("hidden admin.example.test vhost should differ from baseline")
	}
}

func TestExtractCloudAndHiddenIntelFromJSAndStructuralValidation(t *testing.T) {
	js := `
	const cfg = {
		assets: "https://acme-prod-backups.s3.amazonaws.com/export.zip",
		gcs: "https://storage.googleapis.com/acme-ml-models/v1",
		fb: "https://acme-internal-rtdb.firebaseio.com",
		stagingHost: "http://10.42.19.8:8080",
		adminPath: "/api/v2/internal/admin/impersonate"
	};
	`
	buckets, ips, routes := extractCloudAndHiddenIntelFromJS("https://app.acme.test/app.js", js)
	if len(buckets) != 3 {
		t.Fatalf("expected 3 cloud buckets (s3/gcs/firebase), got %+v", buckets)
	}
	if len(ips) != 1 || ips[0] != "10.42.19.8" {
		t.Fatalf("expected RFC1918 IP 10.42.19.8, got %v", ips)
	}
	if len(routes) != 1 || routes[0] != "/api/v2/internal/admin/impersonate" {
		t.Fatalf("expected hidden admin route, got %v", routes)
	}

	// s3Scan structural validation rules:
	s3Ref := cloudBucketRef{Provider: "s3", Bucket: "acme-prod-backups", ProbeURL: "https://acme-prod-backups.s3.amazonaws.com/"}
	// 1. Plain 404 (CDN) must NOT trigger takeover false positive
	if f := classifyCloudBucketResponse(s3Ref, 404, "<html>404 Not Found</html>"); f != nil {
		t.Fatalf("plain 404 must not trigger takeover: %+v", f)
	}
	// 2. Explicit NoSuchBucket on 404 -> TAKEOVER_CANDIDATE
	if f := classifyCloudBucketResponse(s3Ref, 404, "<Error><Code>NoSuchBucket</Code></Error>"); f == nil || f.Finding != "TAKEOVER_CANDIDATE" {
		t.Fatalf("expected TAKEOVER_CANDIDATE, got %+v", f)
	}
	// 3. HTTP 200 XHTML without <ListBucketResult> must NOT trigger PUBLIC_LIST
	if f := classifyCloudBucketResponse(s3Ref, 200, "<?xml version='1.0'?><html>Hello</html>"); f != nil {
		t.Fatalf("XHTML 200 must not trigger PUBLIC_LIST: %+v", f)
	}
	// 4. HTTP 200 with <ListBucketResult> -> PUBLIC_LIST
	if f := classifyCloudBucketResponse(s3Ref, 200, "<ListBucketResult><Name>acme-prod-backups</Name></ListBucketResult>"); f == nil || f.Finding != "PUBLIC_LIST" {
		t.Fatalf("expected PUBLIC_LIST, got %+v", f)
	}
	// 5. Wildcard self-CNAME guard
	if hit := classifyDanglingCNAME("foo.s3.amazonaws.com", []string{"foo.s3.amazonaws.com"}, nil); hit != nil {
		t.Fatalf("self-referencing CNAME must not flag takeover: %+v", hit)
	}
}

func TestParseTHCResponseStripsANSIAndParsesPaginationAndRateLimit(t *testing.T) {
	raw := "\x1b[32m;;Entries: 100/2450\x1b[0m\n" +
		"\x1b[33m;;Rate Limit: You can make 42 requests\x1b[0m\n" +
		"stg-api.example.test\n" +
		"\x1b[36mlegacy-admin.example.test.\x1b[0m\n" +
		";;Next Page: https://ip.thc.org/sb/example.test?l=100&p=2\n"
	p := parseTHCResponse(raw)
	if p.TotalEntries != 2450 || p.RateLimit != 42 {
		t.Fatalf("unexpected header parse: %+v", p)
	}
	if p.NextPage != "https://ip.thc.org/sb/example.test?l=100&p=2" {
		t.Fatalf("unexpected next page: %q", p.NextPage)
	}
	if len(p.Hosts) != 2 || p.Hosts[0] != "stg-api.example.test" || p.Hosts[1] != "legacy-admin.example.test" {
		t.Fatalf("unexpected hosts: %+v", p.Hosts)
	}
}

func TestChaosIndexMatchAndZipExtraction(t *testing.T) {
	entries := []chaosIndexEntry{
		{Name: "eBay", ProgramURL: "https://hackerone.com/ebay", URL: "https://chaos-data.projectdiscovery.io/ebay.zip", Count: 1200, Platform: "hackerone"},
		{Name: "Other", ProgramURL: "https://other.test", URL: "https://chaos-data.projectdiscovery.io/other.zip", Count: 50},
	}
	matched := matchChaosIndexEntries(entries, "ebay.com", "")
	if len(matched) != 1 || matched[0].Name != "eBay" {
		t.Fatalf("expected eBay match, got %+v", matched)
	}

	// Build a real in-memory Chaos .zip containing target + unrelated domains.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("ebay.com.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("api-stg.ebay.com\n*.wild.ebay.com\nunrelated.other.net\nadmin.ebay.com\n"))
	_ = zw.Close()

	hs, err := extractSubdomainsFromChaosZip(buf.Bytes(), "ebay.com", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(hs) != 3 || hs[0] != "admin.ebay.com" || hs[1] != "api-stg.ebay.com" || hs[2] != "wild.ebay.com" {
		t.Fatalf("unexpected extracted chaos hosts: %+v", hs)
	}
}
