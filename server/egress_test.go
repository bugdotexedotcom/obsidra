package server

import "testing"

func TestValidateEgressProxies(t *testing.T) {
	if err := validateEgressProxies([]string{"http://p:8080", "https://q:8443", "socks5://r:1080", " "}); err != nil {
		t.Fatalf("valid pool rejected: %v", err)
	}
	for _, bad := range []string{"ftp://p:21", "p:8080", "http://", "://x"} {
		if err := validateEgressProxies([]string{bad}); err == nil {
			t.Fatalf("invalid proxy %q accepted", bad)
		}
	}
}
