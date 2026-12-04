package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"obsidra/browser"
	"obsidra/requestpolicy"
	"obsidra/traffic"
)

// allowGate approves every navigation target, so the redirect loop follows
// every hop and the echo origin observes one User-Agent per hop.
type allowGate struct{}

func (allowGate) Check(ctx context.Context, target *url.URL, kind string) (browser.Decision, error) {
	return browser.Decision{Allowed: true, Host: target.Host}, nil
}

// echoUserAgents serves /a with a 302 to /b, recording the User-Agent of
// every request that reaches the origin.
func echoUserAgents() (*httptest.Server, func() []string) {
	var mu sync.Mutex
	var got []string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Header.Get("User-Agent"))
		mu.Unlock()
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(h)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

// assertCommonUserAgentEveryHop fails unless the origin saw exactly the
// initial request plus the followed 302 redirect, each announcing the
// project's common assessment User-Agent — never Go's default client banner.
func assertCommonUserAgentEveryHop(t *testing.T, wireUserAgents []string) {
	t.Helper()
	want := requestpolicy.ResolveAssessmentUserAgent("")
	if len(wireUserAgents) != 2 {
		t.Fatalf("the origin saw %d requests, want 2 (the request plus the followed 302): %q", len(wireUserAgents), wireUserAgents)
	}
	for hop, got := range wireUserAgents {
		if got != want {
			t.Errorf("hop %d User-Agent = %q, want %q", hop+1, got, want)
		}
		if strings.Contains(got, "Go-http-client") {
			t.Errorf("hop %d leaked Go's default client User-Agent: %q", hop+1, got)
		}
	}
}

// TestBrowserSessionNavigateFetchUsesCommonUserAgent proves the navigation
// fetcher announces the common assessment User-Agent on every hop when
// traffic capture is off; Go's transport would otherwise stamp
// "User-Agent: Go-http-client/1.1" on the wire.
func TestBrowserSessionNavigateFetchUsesCommonUserAgent(t *testing.T) {
	allowLoopbackPreflight(t)
	srv, seen := echoUserAgents()
	defer srv.Close()
	s := &Server{m: &Manager{}}
	u, err := url.Parse(srv.URL + "/a")
	if err != nil {
		t.Fatal(err)
	}
	_, refusal, err := s.browserSessionFetchResolved(context.Background(), allowGate{}, u, s.browserSessionHTTPClient(0), false)
	if err != nil {
		t.Fatalf("the navigation request failed: %v", err)
	}
	if refusal != nil {
		t.Fatalf("the navigation was refused: %+v", *refusal)
	}
	assertCommonUserAgentEveryHop(t, seen())
}

// TestBrowserSessionNavigateFetchUsesCommonUserAgentThroughCaptureProxy is
// the capture-on twin: the request path runs through the real capture MITM
// proxy, which cannot repair a client that stamps Go's default User-Agent
// (its policy only fills a genuinely absent header), so the common
// assessment User-Agent must be present before the client sends.
func TestBrowserSessionNavigateFetchUsesCommonUserAgentThroughCaptureProxy(t *testing.T) {
	allowLoopbackPreflight(t)
	srv, seen := echoUserAgents()
	defer srv.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	tr, err := traffic.Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	go tr.Start()
	for i := 0; i < 100; i++ {
		if c, dialErr := net.DialTimeout("tcp", addr, 50*time.Millisecond); dialErr == nil {
			c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	s := &Server{m: &Manager{traffic: tr}}
	u, err := url.Parse(srv.URL + "/a")
	if err != nil {
		t.Fatal(err)
	}
	_, refusal, err := s.browserSessionFetchResolved(context.Background(), allowGate{}, u, s.browserSessionHTTPClient(0), false)
	if err != nil {
		t.Fatalf("the navigation request failed: %v", err)
	}
	if refusal != nil {
		t.Fatalf("the navigation was refused: %+v", *refusal)
	}
	assertCommonUserAgentEveryHop(t, seen())
}
