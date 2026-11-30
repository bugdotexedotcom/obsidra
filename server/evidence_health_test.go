package server

import (
	"testing"

	"obsidra/db"
)

func TestEvidenceScopeAllows(t *testing.T) {
	scopes := []db.TaskScope{
		{Kind: "subdomain", Domain: "patientgpt.pennmedicine.k-test.connect-visit.com"},
		{Kind: "root_domain", Domain: "uvahealthpcod.org"},
		{Kind: "dependency", Domain: "api.example.railway.app"},
		{Kind: "cidr", Net: "198.51.100.0/24"},
	}
	yes := []string{"patientgpt.pennmedicine.k-test.connect-visit.com", "app.uvahealthpcod.org", "api.example.railway.app", "198.51.100.7"}
	no := []string{"evil.example", "uvahealthpcod.org.evil.example", "198.51.101.7", ""}
	for _, h := range yes {
		if !evidenceScopeAllows(scopes, h) {
			t.Errorf("%q should be in scope", h)
		}
	}
	for _, h := range no {
		if evidenceScopeAllows(scopes, h) {
			t.Errorf("%q should be out of scope", h)
		}
	}
}
