package agent

import "testing"

func TestHTTPProxiesFromEnvironment(t *testing.T) {
	t.Setenv("OBSIDRA_HTTP_PROXIES", " http://a:1 , socks5://b:2 ,, ")
	got := httpProxies()
	if len(got) != 2 || got[0] != "http://a:1" || got[1] != "socks5://b:2" {
		t.Fatalf("httpProxies = %v", got)
	}
	t.Setenv("OBSIDRA_HTTP_PROXIES", "")
	if got := httpProxies(); got != nil {
		t.Fatalf("empty env = %v, want nil", got)
	}
}
