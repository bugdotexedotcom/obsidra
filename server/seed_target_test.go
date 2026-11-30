package server

import (
	"testing"

	"obsidra/db"
)

func TestIsProgramPlatformHost(t *testing.T) {
	for _, h := range []string{"hackerone.com", "www.hackerone.com", "bugcrowd.com", "app.intigriti.com"} {
		if !isProgramPlatformHost(h) {
			t.Fatalf("%s must be recognized as a program platform", h)
		}
	}
	for _, h := range []string{"pavilionpayments.com", "cert.portal.vippreferred.com", "192.168.147.5"} {
		if isProgramPlatformHost(h) {
			t.Fatalf("%s must not be treated as a program platform", h)
		}
	}
}

func TestScopeSeedHostPrefersDeclaredScope(t *testing.T) {
	scopes := []db.TaskScope{
		{Kind: "subdomain", Domain: "cert.portal.vippreferred.com"},
		{Kind: "root_domain", Domain: "playercashadvantage.com"},
	}
	if got := scopeSeedHost(scopes); got != "playercashadvantage.com" {
		t.Fatalf("scope seed host = %q, want root domain", got)
	}
	if got := scopeSeedHost([]db.TaskScope{{Kind: "subdomain", Domain: "a.example.test"}}); got != "a.example.test" {
		t.Fatalf("subdomain fallback = %q", got)
	}
	if got := scopeSeedHost([]db.TaskScope{{Kind: "cidr", Net: "10.0.0.0/24"}}); got != "" {
		t.Fatalf("cidr-only scope must not seed a host, got %q", got)
	}
}
