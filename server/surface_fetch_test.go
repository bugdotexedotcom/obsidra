package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"obsidra/agent"
	"obsidra/netguard"
	"obsidra/traffic"
)

func TestSurfaceFetchBlocksRedirectSSRF(t *testing.T) {
	var internalHit bool
	internalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalHit = true
		_, _ = w.Write([]byte("internal"))
	}))
	defer internalSrv.Close()

	pubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internalSrv.URL+"/meta", http.StatusFound)
	}))
	defer pubSrv.Close()

	// Start a local capture proxy for configureSurfaceFetch.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	tr, err := traffic.Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	go tr.Start()
	for i := 0; i < 50; i++ {
		if c, derr := net.DialTimeout("tcp", addr, 50*time.Millisecond); derr == nil {
			c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	prevFetch, prevFetchHdr := agent.SurfaceFetch, agent.SurfaceFetchHeaders
	prevGuard := surfaceFetchCheckURL
	t.Cleanup(func() {
		agent.SurfaceFetch = prevFetch
		agent.SurfaceFetchHeaders = prevFetchHdr
		surfaceFetchCheckURL = prevGuard
	})
	surfaceFetchCheckURL = func(ctx context.Context, raw string) error {
		if strings.HasPrefix(raw, pubSrv.URL) {
			return nil
		}
		allowHost, allowNets := browserReachAllowance(ctx)
		return netguard.CheckURLScoped(raw, allowHost, allowNets)
	}

	m := &Manager{dir: t.TempDir(), traffic: tr}
	configureSurfaceFetch(m)

	if _, _, _, err := agent.SurfaceFetch(context.Background(), pubSrv.URL+"/start"); err == nil {
		t.Fatal("SurfaceFetch followed redirect to internal address without error")
	}
	if internalHit {
		t.Fatal("internal redirect target was contacted despite CheckRedirect guard")
	}
}

func TestSurfaceFetchHonorsTaskProxy(t *testing.T) {
	// Configure a task jump proxy pointing to an unreachable upstream (127.0.0.1:9).
	// When taskID=7 is in context, SurfaceFetch must route through task 7's jump proxy
	// (and fail closed) instead of hitting the target via the global proxy!
	var targetHit bool
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit = true
		_, _ = w.Write([]byte("ok"))
	}))
	defer targetSrv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	tr, err := traffic.Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	go tr.Start()
	for i := 0; i < 50; i++ {
		if c, derr := net.DialTimeout("tcp", addr, 50*time.Millisecond); derr == nil {
			c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	m := &Manager{dir: t.TempDir(), traffic: tr}
	if err := m.StartTaskJump(7, "http://127.0.0.1:9", ""); err != nil {
		t.Fatalf("StartTaskJump: %v", err)
	}
	defer m.CloseJumps()

	prevFetch, prevFetchHdr := agent.SurfaceFetch, agent.SurfaceFetchHeaders
	prevGuard := surfaceFetchCheckURL
	t.Cleanup(func() {
		agent.SurfaceFetch = prevFetch
		agent.SurfaceFetchHeaders = prevFetchHdr
		surfaceFetchCheckURL = prevGuard
	})
	surfaceFetchCheckURL = func(context.Context, string) error { return nil }

	configureSurfaceFetch(m)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 7})
	st, _, _, err := agent.SurfaceFetch(ctx, targetSrv.URL)
	if targetHit {
		t.Fatalf("SurfaceFetch bypassed task 7 jump proxy and hit target directly (status=%d err=%v)", st, err)
	}
	if err == nil && st == http.StatusOK {
		t.Fatalf("expected task jump proxy failure, got 200 OK")
	}
}
