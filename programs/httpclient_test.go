package programs

import (
	"net/http"
	"net/url"
	"testing"
)

// TestPlatformProxyFromEnv: an operator whose egress is blocked needs to point the
// pollers at a proxy; the value is a standard proxy URL and anything else is refused
// loudly rather than silently polling direct.
func TestPlatformProxyFromEnv(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == "OBSIDRA_PROGRAMS_PROXY" {
				return v
			}
			return ""
		}
	}
	if p, err := PlatformProxyFromEnv(env("")); err != nil || p != nil {
		t.Fatalf("unset: proxy=%v err=%v", p, err)
	}
	p, err := PlatformProxyFromEnv(env(" http://127.0.0.1:8080 "))
	if err != nil || p == nil || p.Host != "127.0.0.1:8080" || p.Scheme != "http" {
		t.Fatalf("http proxy = %v err=%v", p, err)
	}
	p, err = PlatformProxyFromEnv(env("socks5://127.0.0.1:1080"))
	if err != nil || p == nil || p.Scheme != "socks5" {
		t.Fatalf("socks proxy = %v err=%v", p, err)
	}
	if _, err := PlatformProxyFromEnv(env("127.0.0.1:8080")); err == nil {
		t.Fatal("a bare host:port must be rejected with an explanation")
	}
}

// TestPlatformRedirectPolicyPinsThePlatform: the clients carry API tokens and session
// cookies, so a redirect off the platform must fail instead of being followed.
func TestPlatformRedirectPolicyPinsThePlatform(t *testing.T) {
	policy := platformRedirectPolicy("hackerone.com")
	req := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Request{URL: u}
	}
	for _, allowed := range []string{
		"https://api.hackerone.com/v1/hackers/programs",
		"https://hackerone.com/graphql",
		"https://docs.hackerone.com/x",
	} {
		if err := policy(req(allowed), nil); err != nil {
			t.Fatalf("%s must be allowed: %v", allowed, err)
		}
	}
	for _, denied := range []string{
		"https://evil.test/collect",
		"https://hackerone.com.evil.test/x",
		"https://notreallyhackerone.com/x",
	} {
		if err := policy(req(denied), nil); err == nil {
			t.Fatalf("%s must be refused", denied)
		}
	}
	// Too many hops is refused even on the right host.
	via := make([]*http.Request, 5)
	if err := policy(req("https://hackerone.com/again"), via); err == nil {
		t.Fatal("a redirect chain of 5 must stop")
	}
}

// TestClientsUseTheProxyAndRedirectPolicy: the wired clients must actually carry both,
// otherwise the operator setting would be a no-op.
func TestClientsUseTheProxyAndRedirectPolicy(t *testing.T) {
	proxy, err := url.Parse("http://127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	h1 := NewHackerOneClient("user", "token")
	h1.Proxy = proxy
	if h1.httpClient().CheckRedirect == nil {
		t.Fatal("hackerone client must pin redirects")
	}
	if tr, ok := h1.httpClient().Transport.(*http.Transport); !ok || tr.Proxy == nil {
		t.Fatal("hackerone client must route through the proxy when one is set")
	}

	bc := NewBugcrowdClient("")
	if bc.HTTP.CheckRedirect == nil {
		t.Fatal("bugcrowd client must pin redirects")
	}
}
