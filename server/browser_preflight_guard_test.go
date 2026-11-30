package server

import (
	"context"
	"net"
	"strings"
	"testing"
)

// The preflight reach guard (browserPreflightURLGuard) refuses loopback, private
// and metadata addresses. The browser fixtures drive loopback HTTP servers, so a
// test that exercises the preflight must relax the guard and say so; the guard
// itself is covered separately below.
func allowLoopbackPreflight(t *testing.T) {
	t.Helper()
	previous := browserPreflightURLGuard
	browserPreflightURLGuard = func(context.Context, string) error { return nil }
	t.Cleanup(func() { browserPreflightURLGuard = previous })
}

// The guard is the REACH half of the browser gate: the asset gate decides whether
// a host is in scope, and this decides whether it resolves somewhere a browser
// must never be sent (the operator's console, the capture proxy, Postgres, cloud
// metadata). Without it an in-scope name resolving to 127.0.0.1 reaches them.
func TestBrowserPreflightGuardRefusesInternalAddresses(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:8787/api/stats",
		"http://localhost:8788/",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.5/internal",
		"http://192.168.1.1/",
		"http://[::1]:8787/",
	} {
		if err := browserPreflightURLGuard(context.Background(), raw); err == nil {
			t.Fatalf("%s must be refused by the preflight reach guard", raw)
		} else if !strings.Contains(err.Error(), "not reachable") {
			t.Fatalf("%s refusal must explain itself, got %v", raw, err)
		}
	}
}

// Task scope is the authorization: a private address explicitly declared by the task
// (its own lab subnet) is reachable, while loopback, metadata and out-of-scope private
// addresses stay refused. Without this the browser could not touch the authorized lab
// at all, which is what coverage lost.
func TestBrowserPreflightGuardAllowsTaskScopedPrivateOnly(t *testing.T) {
	previous := browserReachAllowance
	t.Cleanup(func() { browserReachAllowance = previous })
	_, net147, err := net.ParseCIDR("192.168.147.0/24")
	if err != nil {
		t.Fatal(err)
	}
	browserReachAllowance = func(context.Context) (func(string) bool, []*net.IPNet) {
		hosts := func(h string) bool { return h == "lab-web.vuln-bank-blackbox.orb.local" }
		return hosts, []*net.IPNet{net147}
	}
	ctx := context.Background()
	for _, raw := range []string{
		"http://192.168.147.5:8080/api",
		"http://192.168.147.4/login",
	} {
		if err := browserPreflightURLGuard(ctx, raw); err != nil {
			t.Fatalf("in-scope private target %s must be reachable, got %v", raw, err)
		}
	}
	for _, raw := range []string{
		"http://192.168.117.3/",           // private but outside the declared scope
		"http://127.0.0.1:8787/api/stats", // loopback is never scoped
		"http://169.254.169.254/latest/",  // metadata is never scoped
		"http://10.0.0.5/internal",        // private outside the scope
	} {
		if err := browserPreflightURLGuard(ctx, raw); err == nil {
			t.Fatalf("%s must stay refused even with a task scope", raw)
		}
	}
}
