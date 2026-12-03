package db

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"time"
)

// Schema versioning.
//
// schema.sql is written to be idempotent: every statement is guarded, so running it
// twice is harmless. That idempotency is not free. The file re-creates constraints,
// triggers and NOT NULL columns, and each of those takes an ACCESS EXCLUSIVE lock on
// its table. Re-running it on every open therefore blocks concurrent transactions in
// other processes on the same tables - it deadlocks them under load and adds a full
// table scan to every start.
//
// Versioning takes that lock out of steady state: the DDL runs only when the stored
// version is behind the version this binary carries. A second open takes the advisory
// lock, reads one row and performs no DDL at all.
//
// Bumping schemaVersion: change schema.sql in a way that matters to an existing
// database (a new column, constraint, index or trigger, or a data backfill) and bump
// schemaVersion. Even a new CREATE TABLE IF NOT EXISTS needs a bump: a database created
// before it must run the script once more to get the table.
const schemaVersion = 46 // 46: factory_metrics on task_reviews + evidence-gated target_learnings + finding_cold_reviews
// 45: hypotheses close/reopen lifecycle columns (close_reason, new_evidence, reopen_reason)
// 44: capability_gates + seeded_principals (generic authz provenance)
// 41: canonical_routes, canonical_inputs, test_principals, observed_objects, auth_matrix_cells, hypotheses

// 37: host-executed artifact receipts (finding_receipts)

// 36: materialized dependency closure (task_dependency_closure)

// 35: per-surface intent spend (auto out_of_budget)

// 34: surface verdict ledger (verified/not_confirmed/out_of_budget/blocked)

// 33: surface access-state ledger (gated/forbidden/not-routed evidence)

// 32: dependency accession contract (gateway/header/realm)

// 31: dependency edges + explicit scope exclusions

// 30: task_scope source=program (declared program assets imported with provenance)

// 29: observations dedupe key hashes shape (btree row limit)

// 28: findings.duplicate_of (structured duplicate link for triage)

// 27: task_scope_audit trigger (actor/source/reason for every scope mutation)

// schemaMigrationsDDL creates the version ledger. It is a plain CREATE TABLE IF NOT
// EXISTS, so it is safe to run before the version is known.
const schemaMigrationsDDL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version    BIGINT PRIMARY KEY,
	applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`

// applySchemaMigration runs the schema DDL only when the database is behind.
//
// The caller must already hold the schema-migration advisory lock (see
// withSchemaMigrationLock), so two instances can never apply at once. The version row
// is written only after the DDL succeeded, so a crash mid-apply leaves the version
// unchanged and the next open retries.
func applySchemaMigration(ctx context.Context, conn *sql.Conn) error {
	if _, err := conn.ExecContext(ctx, schemaMigrationsDDL); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	var stored int
	if err := conn.QueryRowContext(ctx, `SELECT COALESCE(max(version), 0) FROM schema_migrations`).Scan(&stored); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if stored >= schemaVersion {
		return nil // steady state: no DDL, no table locks
	}
	if err := applySchemaWithRetry(ctx, conn, time.Sleep); err != nil {
		return err
	}
	// Data backfill that cannot be expressed in SQL: the technique cluster is derived in Go
	// from each row's class and technique, and rows written before the column existed carry
	// the ''. It runs inside the migration (under the advisory lock) so recall never reads a
	// half-clustered table.
	if _, err := BackfillHuntMemoryClusters(ctx, conn); err != nil {
		return fmt.Errorf("backfill hunt-memory clusters: %w", err)
	}
	// Old rows carry whole impact paragraphs in the name column; the backfill shortens them and
	// moves the original text into the summary (idempotent: only overlong names are selected).
	if _, err := BackfillTriageVerdicts(ctx, conn); err != nil {
		return fmt.Errorf("backfill triage verdict precedence: %w", err)
	}
	if n, err := BackfillFindingTitles(ctx, conn); err != nil {
		return fmt.Errorf("backfill finding titles: %w", err)
	} else if n > 0 {
		log.Printf("[migrate] shortened %d finding title(s) recorded before the title rule", n)
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, schemaVersion); err != nil {
		return fmt.Errorf("record schema version: %w", err)
	}
	return nil
}
