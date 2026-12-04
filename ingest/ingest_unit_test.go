package ingest

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"obsidra/db"
)

func TestIdentityCandidatesNonHTTPServiceIncludesDomain(t *testing.T) {
	// Non-HTTP service (no URL) must expose its Domain to the allowlist gate.
	domains, ips, urls := identityCandidates(Item{
		Type:        "service",
		Domain:      "db.allowed.example",
		IP:          "198.51.100.10",
		Port:        5432,
		ServiceName: "postgres",
	})
	if len(domains) != 1 || domains[0] != "db.allowed.example" {
		t.Fatalf("non-HTTP service identity domains = %v, want [db.allowed.example]", domains)
	}
	if len(ips) != 1 || ips[0] != "198.51.100.10" {
		t.Fatalf("non-HTTP service identity ips = %v, want [198.51.100.10]", ips)
	}
	if len(urls) != 0 {
		t.Fatalf("non-HTTP service identity urls = %v, want empty", urls)
	}

	// Verify EvaluateAssetGate allows it under a domain allowlist.
	allow := []db.AssetInterceptRule{{Enabled: true, Action: "allow", Kind: "fuzzy_domain", Pattern: ".allowed.example"}}
	if d := db.EvaluateAssetGate(nil, allow, domains, ips, urls); !d.Allowed {
		t.Fatalf("non-HTTP service rejected by domain allowlist: %+v", d)
	}

	// HTTP service with a URL must still ignore a decoy Domain field.
	domains, _, urls = identityCandidates(Item{
		Type:   "service",
		URL:    "https://outside.example/app",
		Domain: "allowed.example",
	})
	if len(domains) != 1 || domains[0] != "outside.example" {
		t.Fatalf("HTTP service identity domains = %v, want [outside.example] (decoy domain must be ignored)", domains)
	}
	if len(urls) != 1 || urls[0] != "https://outside.example/app" {
		t.Fatalf("HTTP service identity urls = %v", urls)
	}

	// Endpoint must also ignore a decoy Domain field even if URL is empty.
	domains, _, _ = identityCandidates(Item{
		Type:   "endpoint",
		Domain: "allowed.example",
	})
	if len(domains) != 0 {
		t.Fatalf("endpoint without URL should not include decoy Domain: %v", domains)
	}
}

type failingRuleDriver struct {
	mu      sync.Mutex
	failSub string
	queries []string
}

func (d *failingRuleDriver) Open(name string) (driver.Conn, error) {
	return &failingRuleConn{drv: d}, nil
}

type failingRuleConn struct {
	drv *failingRuleDriver
}

func (c *failingRuleConn) Prepare(query string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *failingRuleConn) Close() error                              { return nil }
func (c *failingRuleConn) Begin() (driver.Tx, error)                 { return nil, errors.New("unused") }

func (c *failingRuleConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.drv.mu.Lock()
	c.drv.queries = append(c.drv.queries, query)
	failSub := c.drv.failSub
	c.drv.mu.Unlock()
	if strings.Contains(query, failSub) {
		return nil, errors.New("simulated db rule query failure")
	}
	return &emptyDriverRows{}, nil
}

type emptyDriverRows struct{}

func (r *emptyDriverRows) Columns() []string              { return []string{} }
func (r *emptyDriverRows) Close() error                   { return nil }
func (r *emptyDriverRows) Next(dest []driver.Value) error { return io.EOF }

var (
	registerRuleDriverOnce sync.Once
	ruleDriverInst         = &failingRuleDriver{}
)

func openFailingRuleAssetStore(t *testing.T, failSubstring string) *db.AssetStore {
	t.Helper()
	registerRuleDriverOnce.Do(func() {
		sql.Register("ingest_failing_rule_driver", ruleDriverInst)
	})
	ruleDriverInst.mu.Lock()
	ruleDriverInst.failSub = failSubstring
	ruleDriverInst.queries = nil
	ruleDriverInst.mu.Unlock()

	sqlDB, err := sql.Open("ingest_failing_rule_driver", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	return (&db.DB{DB: sqlDB}).Assets()
}

func TestInsertFailsClosedOnInterceptRuleLoadError(t *testing.T) {
	t.Run("global ListAssetInterceptRules error", func(t *testing.T) {
		store := openFailingRuleAssetStore(t, "asset_intercept_rules")
		out, err := Insert(Request{Store: store, TaskID: 0}, []Item{
			{Type: "root_domain", Domain: "blocked.example"},
		})
		if err == nil {
			t.Fatalf("expected Insert to fail closed on ListAssetInterceptRules error, got nil (out=%+v)", out)
		}
		if len(out.Results) != 0 {
			t.Fatalf("expected 0 inserted results when rule loading fails, got %+v", out.Results)
		}
	})

	t.Run("task TaskInterceptRulesSplit error", func(t *testing.T) {
		store := openFailingRuleAssetStore(t, "task_intercept_rules")
		out, err := Insert(Request{Store: store, TaskID: 42}, []Item{
			{Type: "root_domain", Domain: "outside.example"},
		})
		if err == nil {
			t.Fatalf("expected Insert to fail closed on TaskInterceptRulesSplit error, got nil (out=%+v)", out)
		}
		if len(out.Results) != 0 {
			t.Fatalf("expected 0 inserted results when task rule loading fails, got %+v", out.Results)
		}
	})
}
