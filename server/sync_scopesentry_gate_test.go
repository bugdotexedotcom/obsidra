package server

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// Review finding p0-ingest-08: ScopeSentry wrote assets through the store's
// Upsert* methods directly, so the asset gate never ran. A host the global
// block-list refuses (the seeded list refuses .gov, for example) was written as an
// asset by the sync while the identical host was refused from the agent tool and
// the HTTP asset API. The sync now goes through the shared ingestion path.

func ssTestServer(t *testing.T) *Server {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return &Server{m: m}
}

// installGlobalBlockRule adds a global (not task-scoped) block rule.
func installGlobalBlockRule(t *testing.T, s *Server, kind, pattern string) {
	t.Helper()
	rule, err := s.m.pg.CreateAssetInterceptRule(kind, pattern, "scopesentry gate test", true)
	if err != nil {
		t.Fatalf("create global rule: %v", err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM asset_intercept_rules WHERE id=$1`, rule.ID) })
}

func TestScopeSentrySyncHonoursTheGlobalBlockList(t *testing.T) {
	s := ssTestServer(t)
	stamp := time.Now().UnixNano()
	blocked := fmt.Sprintf("blocked-%d.example", stamp)
	allowed := fmt.Sprintf("allowed-%d.example", stamp)
	installGlobalBlockRule(t, s, "exact_domain", blocked)

	as := s.m.Assets()
	synced := map[string]int{}

	// A blocked host must be refused with a reason and must not be persisted.
	raw, _ := json.Marshal(map[string]any{"host": blocked, "type": "A", "value": []string{"203.0.113.9"}})
	reason := s.ssIngest(as, "subdomain", raw, synced)
	if reason == "" {
		t.Fatal("a subdomain on the global block-list must be refused by the sync, not silently written")
	}
	if synced["subdomain"] != 0 {
		t.Fatalf("a refused subdomain was counted as synced: %v", synced)
	}
	var persisted int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM assets WHERE domain = $1`, blocked).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if persisted != 0 {
		t.Fatalf("the blocked host was written as an asset anyway (%d rows)", persisted)
	}

	// An ordinary host still syncs, and is counted.
	rawOK, _ := json.Marshal(map[string]any{"host": allowed, "type": "A", "value": []string{"203.0.113.10"}})
	if reason := s.ssIngest(as, "subdomain", rawOK, synced); reason != "" {
		t.Fatalf("an ordinary subdomain must sync, got %q", reason)
	}
	if synced["subdomain"] != 1 {
		t.Fatalf("synced counter = %d, want 1", synced["subdomain"])
	}
	var found int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM assets WHERE domain = $1`, allowed).Scan(&found); err != nil {
		t.Fatal(err)
	}
	// The IP's bound-domain may add a second row for the same host, so this is
	// "written at all", not "written exactly once".
	if found < 1 {
		t.Fatalf("the allowed host was not written (%d rows)", found)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM assets WHERE domain IN ($1,$2)`, blocked, allowed)
	})
}

// A blocked HTTP service must be refused too: the sync must not be a way around
// the gate for the type the agent tool is most often pointed at.
func TestScopeSentrySyncRefusesBlockedServices(t *testing.T) {
	s := ssTestServer(t)
	stamp := time.Now().UnixNano()
	blocked := fmt.Sprintf("blocked-svc-%d.example", stamp)
	installGlobalBlockRule(t, s, "exact_domain", blocked)

	raw, _ := json.Marshal(map[string]any{
		"domain": blocked, "service": "http", "url": "https://" + blocked + "/admin", "status": 200,
	})
	synced := map[string]int{}
	if reason := s.ssIngest(s.m.Assets(), "service", raw, synced); reason == "" {
		t.Fatal("a service on the global block-list must be refused by the sync")
	}
	if synced["service"] != 0 {
		t.Fatalf("a refused service was counted as synced: %v", synced)
	}
	var persisted int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM assets WHERE url = $1`, "https://"+blocked+"/admin").Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if persisted != 0 {
		t.Fatalf("the blocked service was written as an asset anyway (%d rows)", persisted)
	}
}
