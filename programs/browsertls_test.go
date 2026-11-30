package programs

import (
	"errors"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

// The browser handshake is only worth its cost on the platforms whose CDN rejects the
// standard one, and only after that rejection was observed.
func TestBrowserTLSPlatformMatching(t *testing.T) {
	cases := map[string]bool{
		"api.hackerone.com":     true,
		"hackerone.com":         true,
		"HACKERONE.COM":         true,
		"hackenproof.com":       true,
		"mcp.hackenproof.com":   true,
		"example.com":           false,
		"nothackerone.com":      false,
		"hackerone.com.evil.io": false,
	}
	for host, want := range cases {
		if got := isBrowserTLSPlatform(host); got != want {
			t.Errorf("isBrowserTLSPlatform(%q) = %v, want %v", host, got, want)
		}
	}
}

// A host is remembered after a fingerprint-style failure, and forgotten after the TTL, so a
// CDN that stops blocking us stops costing a browser handshake on every connection.
func TestBrowserTLSHostMemoryExpires(t *testing.T) {
	clearBrowserTLSHosts()
	defer clearBrowserTLSHosts()
	if hostNeedsBrowserTLS("api.hackerone.com") {
		t.Fatal("a fresh host must not be marked")
	}
	markHostNeedsBrowserTLS("api.hackerone.com")
	if !hostNeedsBrowserTLS("api.hackerone.com") {
		t.Fatal("a marked host must be remembered")
	}
	// Case and subdomain are distinct keys on purpose: only the failing host is marked.
	if hostNeedsBrowserTLS("hackerone.com") {
		t.Error("a different host must not inherit the mark")
	}
	// Simulate an expired mark.
	browserTLSHosts.Store("api.hackerone.com", time.Now().Add(-time.Second))
	if hostNeedsBrowserTLS("api.hackerone.com") {
		t.Error("an expired mark must be forgotten")
	}
}

// Only the errors the fingerprint block produces (and the IPv6 blackhole that looks the
// same) may trigger the switch; a certificate or connection error must surface unchanged.
func TestIsTLSHandshakeFailure(t *testing.T) {
	yes := []error{
		errors.New("net/http: TLS handshake timeout"),
		errors.New("remote error: tls: handshake failure"),
		errors.New("read tcp: connection reset by peer"),
		errors.New("unexpected EOF"),
	}
	no := []error{
		nil,
		errors.New("x509: certificate signed by unknown authority"),
		errors.New("dial tcp 1.2.3.4:443: connect: connection refused"),
		errors.New("context deadline exceeded"),
	}
	for _, err := range yes {
		if !isTLSHandshakeFailure(err) {
			t.Errorf("%v should be treated as a handshake failure", err)
		}
	}
	for _, err := range no {
		if isTLSHandshakeFailure(err) {
			t.Errorf("%v must not be treated as a handshake failure", err)
		}
	}
}

// The browser spec must be usable and must offer exactly HTTP/1.1, because net/http on the
// returned connection speaks HTTP/1.1 and negotiating h2 would corrupt every request.
func TestBrowserHelloSpecIsHTTP1Only(t *testing.T) {
	spec := browserHelloSpec()
	if spec == nil {
		t.Fatal("the browser spec could not be built")
	}
	var protos []string
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			protos = alpn.AlpnProtocols
		}
	}
	if len(protos) == 0 {
		t.Fatal("the spec has no ALPN extension")
	}
	if len(protos) != 1 || protos[0] != "http/1.1" {
		t.Fatalf("ALPN = %v, want [http/1.1]", protos)
	}
	// The profile must still look like a browser where it counts: a modern TLS version and
	// a non-trivial cipher list. A hello with two ciphers would fingerprint as a tool again.
	if spec.TLSVersMax != 0 && spec.TLSVersMax < utls.VersionTLS12 {
		t.Errorf("TLSVersMax = %d, want at least TLS 1.2", spec.TLSVersMax)
	}
	if len(spec.CipherSuites) < 8 {
		t.Errorf("cipher suite count = %d, want a browser-sized list", len(spec.CipherSuites))
	}
}
