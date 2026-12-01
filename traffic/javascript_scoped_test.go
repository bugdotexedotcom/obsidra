package traffic

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// Scoped export must only consider exchanges for the task's scope hosts captured after
// the task was created — a shared recorder otherwise leaks other tasks' JavaScript (and
// a restarted lab leaks the previous task's poisoned bodies on the same hostname).
func TestExportJavaScriptScopedFiltersHostAndTime(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()

	tr.record(newFlow("in.scope.test", "GET", "/old.js", nil, []byte("old body"), withRespType("application/javascript")))
	tr.record(newFlow("in.scope.test", "GET", "/fresh.js", nil, []byte("fresh body"), withRespType("application/javascript")))
	tr.record(newFlow("other.test", "GET", "/x.js", nil, []byte("other body"), withRespType("application/javascript")))
	if _, err := tr.db.Exec(`UPDATE exchanges SET ts=1000 WHERE url LIKE '%/old.js'`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`UPDATE exchanges SET ts=2000 WHERE url LIKE '%/fresh.js'`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`UPDATE exchanges SET ts=3000 WHERE url LIKE '%/x.js'`); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(t.TempDir(), "data", "protected", "tasks", "1", "js")
	recs, err := tr.ExportJavaScriptScoped(context.Background(), 100, dest, []string{"in.scope.test"}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || !strings.Contains(recs[0].URL, "fresh.js") {
		t.Fatalf("scoped export = %+v, want only the fresh in-scope record", recs)
	}
}
