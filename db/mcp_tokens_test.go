package db

import (
	"testing"
)

// tokenTestDB opens a database dedicated to the MCP token tests.
func tokenTestDB(t *testing.T) *DB {
	t.Helper()
	return openScratchDB(t, "_mcp_it")
}

func TestMCPTokenLifecycle(t *testing.T) {
	d := tokenTestDB(t)
	const hash = "hash-lifecycle-0001"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM mcp_tokens WHERE token_hash=$1`, hash) })

	created, err := d.CreateMCPToken("laptop", hash, []string{"read"})
	if err != nil {
		t.Fatalf("CreateMCPToken: %v", err)
	}
	if created.ID == 0 || created.Name != "laptop" || len(created.Scopes) != 1 || created.Scopes[0] != "read" {
		t.Fatalf("created token = %+v", created)
	}

	got, err := d.LookupMCPToken(hash)
	if err != nil || got == nil {
		t.Fatalf("LookupMCPToken = (%v, %v)", got, err)
	}
	if got.Name != "laptop" {
		t.Fatalf("lookup returned %+v", got)
	}

	list, err := d.ListMCPTokens()
	if err != nil {
		t.Fatalf("ListMCPTokens: %v", err)
	}
	found := false
	for _, tok := range list {
		if tok.ID == created.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("created token is missing from the list")
	}

	revoked, err := d.RevokeMCPToken(created.ID)
	if err != nil || !revoked {
		t.Fatalf("RevokeMCPToken = (%v, %v)", revoked, err)
	}
	gone, err := d.LookupMCPToken(hash)
	if err != nil {
		t.Fatalf("LookupMCPToken after revoke: %v", err)
	}
	if gone != nil {
		t.Fatalf("a revoked token still authenticates: %+v", gone)
	}
	again, err := d.RevokeMCPToken(created.ID)
	if err != nil || again {
		t.Fatalf("second revoke = (%v, %v), want (false, nil)", again, err)
	}
}

func TestMCPTokenUnknownHashIsNil(t *testing.T) {
	d := tokenTestDB(t)
	got, err := d.LookupMCPToken("no-such-hash")
	if err != nil {
		t.Fatalf("LookupMCPToken: %v", err)
	}
	if got != nil {
		t.Fatalf("unknown hash resolved to %+v", got)
	}
}

func TestMCPTokenTouchRecordsLastUse(t *testing.T) {
	d := tokenTestDB(t)
	const hash = "hash-touch-0002"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM mcp_tokens WHERE token_hash=$1`, hash) })
	created, err := d.CreateMCPToken("touch", hash, []string{"read"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.TouchMCPToken(created.ID); err != nil {
		t.Fatalf("TouchMCPToken: %v", err)
	}
	got, err := d.LookupMCPToken(hash)
	if err != nil || got == nil {
		t.Fatalf("lookup = (%v, %v)", got, err)
	}
	if got.LastUsedAt == nil {
		t.Fatal("last_used_at was not recorded")
	}
}
