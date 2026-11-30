package server

import (
	"testing"

	"obsidra/db"
	"obsidra/traffic"
)

func TestCaptureCandidateTasksRoutesByAuthorizedScope(t *testing.T) {
	scopes := map[int64][]db.TaskScope{
		1: {{Kind: "subdomain", Domain: "api.example.com"}},
		2: {{Kind: "root_domain", Domain: "example.com"}},
		3: {{Kind: "ip", Net: "10.0.0.0/8", Value: "10.1.2.3"}},
		4: {{Kind: "company", CompanyID: ptrInt64(42)}},
	}
	got := captureCandidateTasks(traffic.CapturedEndpoint{Host: "api.example.com"}, scopes)
	if len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("subdomain candidate tasks = %v, want [1 2]", got)
	}
	got = captureCandidateTasks(traffic.CapturedEndpoint{Host: "other.test"}, scopes)
	if len(got) != 0 {
		t.Fatalf("out-of-scope candidate tasks = %v, want none", got)
	}
	got = captureCandidateTasks(traffic.CapturedEndpoint{Host: "10.1.2.3"}, scopes)
	if len(got) != 1 || got[0] != 3 {
		t.Fatalf("ip candidate tasks = %v, want [3]", got)
	}
}

func ptrInt64(v int64) *int64 { return &v }
