package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"obsidra/netguard"
)

func TestClusterDuplicateProbeResponsesCollapsesIdenticalParkedHosts(t *testing.T) {
	in := []WideScopeProbeResult{
		{Host: "park1.example.com", StatusCode: 403, Title: "Access Denied", ContentLength: 1024, Score: 10},
		{Host: "park2.example.com", StatusCode: 403, Title: "Access Denied", ContentLength: 1050, Score: 10},
		{Host: "park3.example.com", StatusCode: 403, Title: "Access Denied", ContentLength: 1100, Score: 10},
		{Host: "dev-api.example.com", StatusCode: 200, Title: "Swagger UI", ContentLength: 4200, Score: 95},
	}

	unique, dups := clusterDuplicateProbeResponses(in)
	if len(unique) != 2 {
		t.Fatalf("expected 2 unique clusters, got %d (%+v)", len(unique), unique)
	}
	if unique[0].Host != "dev-api.example.com" {
		t.Fatalf("expected highest-scoring unique host dev-api.example.com first, got %s", unique[0].Host)
	}
	if len(dups) != 1 || dups[0].Count != 3 {
		t.Fatalf("expected 1 duplicate cluster of size 3, got %+v", dups)
	}
}

func TestRunGoHTTPBatchExtractsTitleAndTech(t *testing.T) {
	prev := wideScopeCheckURL
	wideScopeCheckURL = func(context.Context, string) error { return nil }
	t.Cleanup(func() { wideScopeCheckURL = prev })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Envoy")
		w.Header().Set("X-Powered-By", "Next.js")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><head><title>Partner Admin Portal</title></head><body><script src="/_next/static/app.js"></script></body></html>`))
	}))
	defer srv.Close()

	got := runGoHTTPBatch(context.Background(), srv.Client(), "http", []string{srv.URL})
	if len(got) != 1 {
		t.Fatalf("expected 1 probe result, got %d", len(got))
	}
	if got[0].StatusCode != 200 || got[0].Title != "Partner Admin Portal" {
		t.Fatalf("unexpected probe result: %+v", got[0])
	}
	hasNext := false
	for _, tech := range got[0].Technologies {
		if tech == "Next.js" {
			hasNext = true
		}
	}
	if !hasNext {
		t.Fatalf("expected Next.js in technologies, got %v", got[0].Technologies)
	}
}

func TestNormalizeTriageTargetRejectsWildcardAndInjection(t *testing.T) {
	if got := normalizeTriageTarget("*.api.example.com"); got != "api.example.com" {
		t.Fatalf("got %q, want api.example.com", got)
	}
	if got := normalizeTriageTarget("https://DEV-API.Example.com/login"); got != "https://dev-api.example.com" {
		t.Fatalf("got %q, want https://dev-api.example.com", got)
	}
	if got := normalizeTriageTarget("api.example.com; id"); got != "" {
		t.Fatalf("expected shell-metachar target rejected, got %q", got)
	}
}

func TestRunGoHTTPBatchBlocksSSRFAndRedirectSSRF(t *testing.T) {
	// 1. Direct loopback / metadata URL must not be probed.
	var directHit bool
	directSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHit = true
		_, _ = w.Write([]byte("internal"))
	}))
	defer directSrv.Close()

	got := runGoHTTPBatch(context.Background(), directSrv.Client(), "http", []string{directSrv.URL})
	if len(got) != 0 || directHit {
		t.Fatalf("loopback target was probed despite netguard: len=%d hit=%v", len(got), directHit)
	}

	// 2. Redirect to internal target must be blocked on redirect hop.
	var secretHit bool
	secretSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secretHit = true
		_, _ = w.Write([]byte("secret"))
	}))
	defer secretSrv.Close()

	pubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, secretSrv.URL+"/meta", http.StatusFound)
	}))
	defer pubSrv.Close()

	prev := wideScopeCheckURL
	t.Cleanup(func() { wideScopeCheckURL = prev })
	wideScopeCheckURL = func(ctx context.Context, raw string) error {
		if strings.HasPrefix(raw, pubSrv.URL) {
			return nil
		}
		allowHost, allowNets := browserReachAllowance(ctx)
		return netguard.CheckURLScoped(raw, allowHost, allowNets)
	}

	got2 := runGoHTTPBatch(context.Background(), pubSrv.Client(), "http", []string{pubSrv.URL})
	if len(got2) != 0 || secretHit {
		t.Fatalf("redirect to internal target succeeded: len=%d secretHit=%v", len(got2), secretHit)
	}
}

func TestWideScopeProxySelectionHonorsTaskAndGlobalProxy(t *testing.T) {
	m := &Manager{dir: t.TempDir(), globalProxy: "http://127.0.0.1:9999"}
	s := &Server{m: m}
	if pURL, _ := s.wideScopeProxyForTask(7); pURL != "http://127.0.0.1:9999" {
		t.Fatalf("global proxy fallback = %q, want http://127.0.0.1:9999", pURL)
	}
	if err := m.StartTaskJump(7, "http://127.0.0.1:9", ""); err != nil {
		t.Fatalf("StartTaskJump: %v", err)
	}
	defer m.CloseJumps()
	taskAddr, taskCA, ok := m.TaskProxy(7)
	if !ok {
		t.Fatal("TaskProxy(7) missing")
	}
	pURL, pCA := s.wideScopeProxyForTask(7)
	if pURL != "http://"+taskAddr || pCA != taskCA {
		t.Fatalf("task proxy = (%q, %q), want (%q, %q)", pURL, pCA, "http://"+taskAddr, taskCA)
	}
}
