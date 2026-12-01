package db

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Root cause of the concurrent-suite deadlocks: every db.Open re-ran schema.sql,
// whose constraint/trigger/NOT NULL statements take ACCESS EXCLUSIVE on their tables.
// A second process opening the database therefore blocked (and deadlocked) whatever
// transactions were live on those tables.
//
// The fix is versioning: the DDL runs once per schema version, so a steady-state open
// takes no table locks. This test pins that property: with a transaction holding a row
// lock on assets, a second Open must return immediately instead of waiting for it.
func TestOpenDoesNotBlockBehindALiveTransaction(t *testing.T) {
	dsn := testDSN(t)
	first, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = first.Close() })

	// A live transaction holding a row lock on a table the schema DDL locks.
	tx, err := first.Begin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	if _, err := tx.Exec(`INSERT INTO assets (type, ip) VALUES ('ip', '203.0.113.77')`); err != nil {
		t.Fatalf("seed a row: %v", err)
	}
	if _, err := tx.Exec(`SELECT id FROM assets WHERE ip = '203.0.113.77' FOR UPDATE`); err != nil {
		t.Fatalf("lock the row: %v", err)
	}
	t.Cleanup(func() { _, _ = first.Exec(`DELETE FROM assets WHERE ip = '203.0.113.77'`) })

	// A second open must not wait on that lock. The DDL it used to run would block
	// here until the transaction ended; the versioned path does no DDL.
	done := make(chan error, 1)
	go func() {
		second, openErr := Open(dsn)
		if openErr == nil {
			_ = second.Close()
		}
		done <- openErr
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("second open: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a second Open blocked behind a live transaction: the schema DDL still runs on every open (ACCESS EXCLUSIVE on assets)")
	}
}

// The version ledger must record exactly the current version, so a later binary with a
// bumped version knows it has work to do.
func TestOpenRecordsTheSchemaVersion(t *testing.T) {
	d := openSchemaTestDB(t)
	var stored int
	if err := d.QueryRow(`SELECT COALESCE(max(version), 0) FROM schema_migrations`).Scan(&stored); err != nil {
		t.Fatalf("read schema version: %v", err)
	}
	if stored != schemaVersion {
		t.Fatalf("recorded schema version = %d, want %d", stored, schemaVersion)
	}
}

// A second open must be a no-op for the ledger: no duplicate rows, and it must not
// re-apply the DDL (the version stays single).
func TestSecondOpenDoesNotReapplyTheSchema(t *testing.T) {
	dsn := testDSN(t)
	first, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	_ = first.Close()

	second, err := Open(dsn)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	t.Cleanup(func() { _ = second.Close() })
	var rows int
	// The ledger keeps one row per version it applied, so an upgraded database holds
	// the old rows too. What must not happen is this version being recorded twice.
	if err := second.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = $1`, schemaVersion).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("schema_migrations rows for version %d = %d, want exactly one", schemaVersion, rows)
	}
}

// openSchemaTestDB opens the shared test database.
func openSchemaTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

var _ = context.Background

func TestSchemaDefinesCanonicalMatrixAndHypothesisTables(t *testing.T) {
	if schemaVersion < 41 {
		t.Fatalf("schemaVersion = %d, want >= 41 for canonical hunting schema", schemaVersion)
	}
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS canonical_routes",
		"CREATE TABLE IF NOT EXISTS canonical_inputs",
		"CREATE TABLE IF NOT EXISTS test_principals",
		"CREATE TABLE IF NOT EXISTS observed_objects",
		"CREATE TABLE IF NOT EXISTS auth_matrix_cells",
		"CREATE UNIQUE INDEX IF NOT EXISTS uq_auth_matrix_cells_identity",
		"CREATE TABLE IF NOT EXISTS hypotheses",
	} {
		if !strings.Contains(schemaSQL, want) {
			t.Fatalf("schema.sql missing %q", want)
		}
	}
}
