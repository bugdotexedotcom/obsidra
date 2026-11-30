package db

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
)

// Several suites run against a database of their own, derived from the shared
// test DSN with an "_it" suffix, because they tamper with data (a broken audit
// chain, migrated secrets, ...) that the shared database must not keep. Open
// creates such a database on first use and every test that asks for the same
// suffix shares it for the whole run. TestMain drops the ones this run opened
// once the last test has finished, so repeated runs do not pile databases up
// on the server.
var scratchDatabases = struct {
	sync.Mutex
	dsns map[string]string // database name -> DSN
}{dsns: map[string]string{}}

// openScratchDB opens the dedicated database for suffix (for example
// "_audit_it") and records it for the end-of-run drop.
func openScratchDB(t *testing.T, suffix string) *DB {
	t.Helper()
	u, err := url.Parse(testDSN(t))
	if err != nil {
		t.Fatalf("parse test DSN: %v", err)
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + suffix
	d, err := Open(u.String())
	if err != nil {
		t.Fatalf("open scratch database %q: %v", suffix, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	scratchDatabases.Lock()
	scratchDatabases.dsns[strings.TrimPrefix(u.Path, "/")] = u.String()
	scratchDatabases.Unlock()
	return d
}

// runAndDropScratch runs the package's tests and then drops every scratch
// database they opened. A failed drop is reported but never fails the run.
func runAndDropScratch(m *testing.M) int {
	code := m.Run()
	dropScratchDatabases()
	return code
}

func dropScratchDatabases() {
	scratchDatabases.Lock()
	defer scratchDatabases.Unlock()
	for name, dsn := range scratchDatabases.dsns {
		// Only databases a helper derived with the "_it" suffix, never the
		// shared test database itself.
		if !strings.HasSuffix(name, "_it") {
			continue
		}
		if err := dropDatabase(dsn, name); err != nil {
			fmt.Fprintf(os.Stderr, "db tests: drop scratch database %s: %v\n", name, err)
		}
	}
}

func dropDatabase(dsn, name string) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return err
	}
	u.Path = "/postgres"
	admin, err := sql.Open("pgx", u.String())
	if err != nil {
		return err
	}
	defer admin.Close()
	// A stray connection would make DROP DATABASE fail, and the run is over.
	_, _ = admin.Exec(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`, name)
	_, err = admin.Exec(`DROP DATABASE IF EXISTS "` + name + `"`)
	return err
}
