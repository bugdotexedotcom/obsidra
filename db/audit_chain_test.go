package db

import (
	"fmt"
	"testing"
)

// auditTestDB opens a database dedicated to the audit-chain tests: those tests
// deliberately tamper with links to prove detection, and the shared test
// database must not be left with a broken chain for the other suites.
func auditTestDB(t *testing.T) *DB {
	t.Helper()
	return openScratchDB(t, "_audit_it")
}

func chainCount(t *testing.T, d *DB) int64 {
	t.Helper()
	var n int64
	if err := d.QueryRow(`SELECT count(*) FROM audit_chain_log`).Scan(&n); err != nil {
		t.Fatalf("count audit_chain_log: %v", err)
	}
	return n
}

func mustVerifyChain(t *testing.T, d *DB) ChainVerifyResult {
	t.Helper()
	res, err := d.VerifyAuditChain()
	if err != nil {
		t.Fatalf("VerifyAuditChain: %v", err)
	}
	if !res.OK {
		t.Fatalf("chain is broken at id %d after %d checked links", res.BrokenID, res.Checked)
	}
	return res
}

// TestCreateDecidedInterceptAppendsChainLink: a decision recorded as terminal in
// one insert must be chained in the same commit.
func TestCreateDecidedInterceptAppendsChainLink(t *testing.T) {
	d := auditTestDB(t)
	before := chainCount(t, d)
	id, err := d.CreateDecidedIntercept(0, 0, "", "worker-audit", "Bash", []byte(`{"command":"ls"}`), "denied", "audit chain test")
	if err != nil {
		t.Fatalf("CreateDecidedIntercept: %v", err)
	}
	if got := chainCount(t, d); got != before+1 {
		t.Fatalf("audit_chain_log rows = %d, want %d", got, before+1)
	}
	var tool, status, source, pendingID string
	err = d.QueryRow(`SELECT tool_name, status, decision_source, pending_id::text
		FROM audit_chain_log ORDER BY id DESC LIMIT 1`).Scan(&tool, &status, &source, &pendingID)
	if err != nil {
		t.Fatalf("read last link: %v", err)
	}
	if tool != "Bash" || status != "denied" || pendingID != fmt.Sprint(id) {
		t.Fatalf("link does not describe the decision: tool=%q status=%q pending=%q", tool, status, pendingID)
	}
	mustVerifyChain(t, d)
}

// TestResolveInterceptChainsOnlyTheWinningSettlement: a pending row must be
// chained exactly once, by whichever call actually settles it.
func TestResolveInterceptChainsOnlyTheWinningSettlement(t *testing.T) {
	d := auditTestDB(t)
	pendingID, err := d.CreateInterceptPending(0, 0, "", "worker-audit", "Write", []byte(`{"file_path":"x"}`), "audit chain test")
	if err != nil {
		t.Fatalf("CreateInterceptPending: %v", err)
	}
	before := chainCount(t, d)
	won, err := d.ResolveIntercept(pendingID, "allowed", "allow", "approved by test")
	if err != nil || !won {
		t.Fatalf("first ResolveIntercept = (%v, %v), want (true, nil)", won, err)
	}
	if got := chainCount(t, d); got != before+1 {
		t.Fatalf("audit_chain_log rows = %d, want %d", got, before+1)
	}
	won, err = d.ResolveIntercept(pendingID, "denied", "deny", "second decision")
	if err != nil || won {
		t.Fatalf("repeat ResolveIntercept = (%v, %v), want (false, nil)", won, err)
	}
	if got := chainCount(t, d); got != before+1 {
		t.Fatalf("a losing settlement added a link: rows = %d, want %d", got, before+1)
	}
	mustVerifyChain(t, d)
}

// TestAuditChainLinksAreSequential pins the chain shape: each link stores the
// hash of the link appended immediately before it.
func TestAuditChainLinksAreSequential(t *testing.T) {
	d := auditTestDB(t)
	for i := 0; i < 2; i++ {
		if _, err := d.CreateDecidedIntercept(0, 0, "", "worker-audit", "Bash",
			[]byte(fmt.Sprintf(`{"command":"echo %d"}`, i)), "allowed", "chain shape test"); err != nil {
			t.Fatalf("create link %d: %v", i, err)
		}
	}
	var prevHash, hash, nextPrev string
	err := d.QueryRow(`SELECT prev_hash, hash FROM audit_chain_log ORDER BY id DESC LIMIT 1 OFFSET 1`).Scan(&prevHash, &hash)
	if err != nil {
		t.Fatalf("read second-to-last link: %v", err)
	}
	if err := d.QueryRow(`SELECT prev_hash FROM audit_chain_log ORDER BY id DESC LIMIT 1`).Scan(&nextPrev); err != nil {
		t.Fatalf("read last link: %v", err)
	}
	if nextPrev != hash {
		t.Fatalf("last link prev_hash = %q, want the previous link's hash %q", nextPrev, hash)
	}
	mustVerifyChain(t, d)
}

// TestAuditChainRejectsMutation: immutability is enforced by the database, not
// by convention.
func TestAuditChainRejectsMutation(t *testing.T) {
	d := auditTestDB(t)
	if _, err := d.CreateDecidedIntercept(0, 0, "", "worker-audit", "Bash", []byte(`{}`), "denied", "mutation test"); err != nil {
		t.Fatalf("create link: %v", err)
	}
	if _, err := d.Exec(`UPDATE audit_chain_log SET reason='edited' WHERE id=(SELECT max(id) FROM audit_chain_log)`); err == nil {
		t.Fatal("UPDATE on audit_chain_log succeeded, want a trigger error")
	}
	if _, err := d.Exec(`DELETE FROM audit_chain_log WHERE id=(SELECT max(id) FROM audit_chain_log)`); err == nil {
		t.Fatal("DELETE on audit_chain_log succeeded, want a trigger error")
	}
	if _, err := d.Exec(`TRUNCATE audit_chain_log`); err == nil {
		t.Fatal("TRUNCATE on audit_chain_log succeeded, want a trigger error")
	}
}

// TestAuditChainVerifyDetectsForgery: even if the immutability trigger is
// bypassed (a superuser can disable it), re-deriving the chain catches the edit.
func TestAuditChainVerifyDetectsForgery(t *testing.T) {
	d := auditTestDB(t)
	mustVerifyChain(t, d)

	if _, err := d.Exec(`ALTER TABLE audit_chain_log DISABLE TRIGGER USER`); err != nil {
		t.Fatalf("disable trigger: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM audit_chain_log WHERE prev_hash = 'forged-prev'`)
		if _, err := d.Exec(`ALTER TABLE audit_chain_log ENABLE TRIGGER USER`); err != nil {
			t.Errorf("re-enable trigger: %v", err)
		}
	})

	var forgedID int64
	err := d.QueryRow(`INSERT INTO audit_chain_log
		(pending_id, agent_name, tool_name, input_digest, decision_source, status, reason, prev_hash, hash)
		VALUES (NULL, 'worker-audit', 'Bash', 'deadbeef', 'rule', 'allowed', 'forged', 'forged-prev', 'forged-hash')
		RETURNING id`).Scan(&forgedID)
	if err != nil {
		t.Fatalf("insert forged link: %v", err)
	}
	res, err := d.VerifyAuditChain()
	if err != nil {
		t.Fatalf("VerifyAuditChain: %v", err)
	}
	if res.OK || res.BrokenID != forgedID {
		t.Fatalf("verification = %+v, want a break at the forged link %d", res, forgedID)
	}
}
