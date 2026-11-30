package netguard

import (
	"strings"
	"testing"
)

// TestBlockedLiteralAddresses: the guard refuses the ranges an agent must never
// reach on its own, including the cloud metadata endpoint.
func TestBlockedLiteralAddresses(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "::1", "10.0.0.5", "172.16.3.4", "192.168.1.1",
		"169.254.169.254", "0.0.0.0", "fc00::1", "fe80::1",
	}
	for _, host := range blocked {
		if reason, is := BlockedHost(host); !is {
			t.Errorf("BlockedHost(%q) = allowed, want blocked (%s)", host, reason)
		}
	}
	for _, host := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if reason, is := BlockedHost(host); is {
			t.Errorf("BlockedHost(%q) = blocked (%s), want allowed", host, reason)
		}
	}
}

func TestCheckURLRejectsNonHTTPAndLoopback(t *testing.T) {
	for _, raw := range []string{"http://127.0.0.1:8080/x", "http://localhost/admin", "https://169.254.169.254/latest/meta-data/"} {
		if err := CheckURL(raw); err == nil {
			t.Errorf("CheckURL(%q) = allowed, want blocked", raw)
		}
	}
	if err := CheckURL("http://10.1.2.3/"); err == nil || !strings.Contains(err.Error(), "10.1.2.3") {
		t.Errorf("CheckURL(private) error = %v, want it to name the address", err)
	}
	if err := CheckURL("ftp://example.test/"); err == nil {
		t.Error("CheckURL(ftp) = allowed, want scheme rejected")
	}
	if err := CheckURL("http://example.com/"); err != nil {
		t.Errorf("CheckURL(public name) = %v, want allowed", err)
	}
	if err := CheckURL("not a url"); err == nil {
		t.Error("CheckURL(garbage) = allowed")
	}
}

// TestPolicyMatchesCheckURL keeps the SDK hook and the direct check in sync.
func TestPolicyMatchesCheckURL(t *testing.T) {
	if Policy("http://127.0.0.1/") == nil {
		t.Fatal("Policy allowed loopback")
	}
	if Policy("http://example.com/") != nil {
		t.Fatal("Policy blocked a public host")
	}
}

// Audit fix (240b8d3): the reach guard was bypassable with inet_aton aliases, because
// net.ParseIP rejects them, the guard saw "not an IP", DNS failed, and the fetch
// proceeded. These are the forms the reviewer's repro used - each one reaches loopback
// when interpreted by getaddrinfo, curl or a browser.
func TestNetguardRefusesLegacyIPv4Aliases(t *testing.T) {
	for _, raw := range []string{
		"http://2130706433/",   // decimal 127.0.0.1
		"http://0x7f000001/",   // hex 127.0.0.1
		"http://017700000001/", // octal 127.0.0.1
		"http://127.1/",        // two-part shorthand
		"http://0/",            // single zero
		"http://0x7f.1/",       // mixed hex shorthand
		"http://2130706433:8080/x",
	} {
		if err := CheckURL(raw); err == nil {
			t.Fatalf("%s must be refused: it names a loopback/unspecified address", raw)
		}
	}
	// A public address and an ordinary host stay allowed.
	for _, raw := range []string{"http://93.184.216.34/", "http://example.com/"} {
		if err := CheckURL(raw); err != nil {
			t.Fatalf("%s must stay allowed: %v", raw, err)
		}
	}
}

// The ranges IsPrivate misses but that are still internal: carrier-grade NAT (where
// Alibaba's metadata service lives) and the Azure wire server.
func TestNetguardRefusesMetadataAndCGNATRanges(t *testing.T) {
	for _, raw := range []string{
		"http://100.100.100.200/latest/meta-data/",
		"http://100.64.0.1/",
		"http://168.63.129.16/",
		"http://192.0.0.192/",
	} {
		if err := CheckURL(raw); err == nil {
			t.Fatalf("%s must be refused as internal", raw)
		}
	}
}

// BlockedHost is asserted DIRECTLY here, with no DNS in the path. CheckURL also resolves
// names, and some resolvers interpret these numeric hosts, so a CheckURL-only assertion
// can pass on the resolver's answer instead of on the parser - a mutation proved exactly
// that (removing parseLegacyIPv4 left the CheckURL test green).
func TestBlockedHostParsesInetAtonAliases(t *testing.T) {
	for _, host := range []string{
		"2130706433",   // decimal 127.0.0.1
		"0x7f000001",   // hex 127.0.0.1
		"017700000001", // octal 127.0.0.1
		"127.1",        // two-part shorthand
		"0",            // single zero
		"0x7f.1",       // mixed hex shorthand
	} {
		if reason, blocked := BlockedHost(host); !blocked {
			t.Fatalf("BlockedHost(%q) must refuse it, reason=%q", host, reason)
		}
	}
	// Ordinary hosts and public addrs are not blocked by the literal check.
	for _, host := range []string{"example.com", "93.184.216.34"} {
		if reason, blocked := BlockedHost(host); blocked {
			t.Fatalf("BlockedHost(%q) = blocked (%s), want allowed", host, reason)
		}
	}
}
