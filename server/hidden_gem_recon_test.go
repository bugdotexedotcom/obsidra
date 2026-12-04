package server

import (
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
	b1, _, err := probeVhostOne(context.Background(), client, srv.URL, "random-canary-1.example.test")
	if err != nil {
		t.Fatal(err)
	}
	b2, _, err := probeVhostOne(context.Background(), client, srv.URL, "random-canary-2.example.test")
	if err != nil {
		t.Fatal(err)
	}
	baselines := []vhostProbeFingerprint{b1, b2}

	fpNoise, _, _ := probeVhostOne(context.Background(), client, srv.URL, "nope.example.test")
	if vhostDiffersFromBaseline(fpNoise, baselines) {
		t.Fatalf("default 404 vhost should match baseline")
	}
	fpAdmin, _, _ := probeVhostOne(context.Background(), client, srv.URL, "admin.example.test")
	if !vhostDiffersFromBaseline(fpAdmin, baselines) {
		t.Fatalf("hidden admin.example.test vhost should differ from baseline")
	}
}
