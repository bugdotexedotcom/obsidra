package server

import (
	"path/filepath"
	"testing"
)

func TestResolveBrowserSessionEngineHandlesGenericAliasesAndRejectsUnknown(t *testing.T) {
	registered := map[string]bool{"obscura-cdp": true}
	lookup := func(name string) bool { return registered[name] }

	// Empty defaults to obscura-cdp.
	eng, note, ok := resolveBrowserSessionEngine("", lookup, []string{"obscura-cdp"})
	if !ok || eng != "obscura-cdp" || note != "" {
		t.Fatalf("empty engine = (%q, %q, %v), want (obscura-cdp, '', true)", eng, note, ok)
	}

	// Generic aliases ("playwright", "chrome", "default") auto-resolve to obscura-cdp.
	for _, alias := range []string{"playwright", "playwright-mcp", "chrome", "chromium", "default"} {
		eng, note, ok := resolveBrowserSessionEngine(alias, lookup, []string{"obscura-cdp"})
		if !ok || eng != "obscura-cdp" || note == "" {
			t.Fatalf("alias %q = (%q, %q, %v), want fallback to obscura-cdp with note", alias, eng, note, ok)
		}
	}

	// Non-alias unknown engine still fails honestly.
	if eng, _, ok := resolveBrowserSessionEngine("nonexistent-engine", lookup, []string{"obscura-cdp"}); ok || eng != "" {
		t.Fatalf("unknown engine must fail, got (%q, %v)", eng, ok)
	}
}

func TestBrowserSessionProfilePathAndProxyPolicyIsolation(t *testing.T) {
	base := "/data/protected/tasks/42/browser"
	// Default (empty slot) preserves legacy path.
	if got := browserSessionProfilePath(base, "obscura-cdp", ""); got != filepath.Join(base, "profiles", "obscura-cdp") {
		t.Fatalf("default profile path = %q", got)
	}
	// Account A and Account B get distinct isolated profile directories.
	pA := browserSessionProfilePath(base, "obscura-cdp", "Account A!")
	pB := browserSessionProfilePath(base, "obscura-cdp", "account-b")
	if pA == pB || filepath.Base(pA) != "account-a" || filepath.Base(pB) != "account-b" {
		t.Fatalf("isolated slot paths = (%q, %q), want distinct account-a / account-b", pA, pB)
	}
	// Path traversal in profile_slot must be neutralized.
	pTrav := browserSessionProfilePath(base, "obscura-cdp", "../../etc/passwd")
	if !filepath.IsAbs(pTrav) || filepath.Dir(pTrav) != filepath.Join(base, "profiles", "obscura-cdp") {
		t.Fatalf("traversal slot escaped profile dir: %q", pTrav)
	}

	// Proxy policy resolution: default capture-proxy when capture on, explicit direct allowed for TLS login.
	if got, err := resolveBrowserProxyPolicy("", true); err != nil || got != "capture-proxy" {
		t.Fatalf("default with capture = (%q, %v), want capture-proxy", got, err)
	}
	if got, err := resolveBrowserProxyPolicy("direct", true); err != nil || got != "direct" {
		t.Fatalf("explicit direct = (%q, %v), want direct", got, err)
	}
	if _, err := resolveBrowserProxyPolicy("socks9", true); err == nil {
		t.Fatal("invalid proxy_policy must return error")
	}
}
