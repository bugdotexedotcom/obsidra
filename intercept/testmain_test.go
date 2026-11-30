package intercept

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// scratchDSN is the DSN of the dedicated database testDB opened, remembered so
// TestMain can drop it once the suite has finished. db.Open creates a missing
// database on first use, so without this every run would leave one more
// "<name>_intercept_it" database on the server.
var scratchDSN = struct {
	sync.Mutex
	value string
}{}

func rememberScratchDSN(dsn string) {
	scratchDSN.Lock()
	scratchDSN.value = dsn
	scratchDSN.Unlock()
}

func TestMain(m *testing.M) {
	code := m.Run()
	dropScratchDatabase()
	os.Exit(code)
}

// dropScratchDatabase drops the dedicated database, never the shared one. A
// failure is reported but does not fail the run.
func dropScratchDatabase() {
	scratchDSN.Lock()
	dsn := scratchDSN.value
	scratchDSN.Unlock()
	if dsn == "" {
		return
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return
	}
	name := strings.TrimPrefix(u.Path, "/")
	if !strings.HasSuffix(name, "_intercept_it") {
		return
	}
	u.Path = "/postgres"
	admin, err := sql.Open("pgx", u.String())
	if err != nil {
		fmt.Fprintf(os.Stderr, "intercept tests: open admin connection: %v\n", err)
		return
	}
	defer admin.Close()
	// A stray connection would make DROP DATABASE fail, and the run is over.
	_, _ = admin.Exec(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`, name)
	if _, err := admin.Exec(`DROP DATABASE IF EXISTS "` + name + `"`); err != nil {
		fmt.Fprintf(os.Stderr, "intercept tests: drop scratch database %s: %v\n", name, err)
	}
}
