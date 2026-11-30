package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// TestRecordHuntMemoryAccumulates: repeated attempts on the same direction are one row with
// counters, so "failed three times" is visible instead of three disconnected notes.
func TestRecordHuntMemoryAccumulates(t *testing.T) {
	d := costDB(t)
	ctx := context.Background()
	base := HuntMemoryEntry{ScopeHost: "https://api.Example.com:8443/x", VulnClass: "IDOR", Technique: "swap the object id on /orders/{id}", TaskID: 7}
	for i, outcome := range []HuntOutcome{HuntFailed, HuntFailed, HuntWorked} {
		e := base
		e.Outcome = outcome
		e.Note = "attempt " + string(rune('a'+i))
		if err := d.RecordHuntMemory(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	class := "idor"
	got, err := d.SearchHuntMemory(ctx, HuntMemoryQuery{Host: "api.example.com", Class: &class})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("rows = %d, want one accumulated row", len(got))
	}
	m := got[0]
	if m.Attempts != 3 || m.Failures != 2 || m.Successes != 1 {
		t.Fatalf("counters = attempts %d failures %d successes %d, want 3/2/1", m.Attempts, m.Failures, m.Successes)
	}
	if m.ScopeHost != "api.example.com" {
		t.Fatalf("host = %q, want the normalized host", m.ScopeHost)
	}
	if m.LastOutcome != HuntWorked {
		t.Fatalf("last outcome = %q, want worked", m.LastOutcome)
	}
}

// TestSearchHuntMemoryFiltersAndRanks: recall must answer "what worked here" and "what is
// already dead here" from the same table, scoped to the host and its subdomains.
func TestSearchHuntMemoryFiltersAndRanks(t *testing.T) {
	d := costDB(t)
	ctx := context.Background()
	entries := []HuntMemoryEntry{
		{ScopeHost: "shop.mem2.test", VulnClass: "idor", Technique: "id swap", Outcome: HuntFailed},
		{ScopeHost: "shop.mem2.test", VulnClass: "idor", Technique: "id swap", Outcome: HuntFailed},
		{ScopeHost: "shop.mem2.test", VulnClass: "xss", Technique: "stored in reviews", Outcome: HuntWorked},
		{ScopeHost: "other.mem2.test", VulnClass: "idor", Technique: "id swap", Outcome: HuntWorked},
	}
	for _, e := range entries {
		if err := d.RecordHuntMemory(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	// Host matching includes subdomains of the queried root.
	all, err := d.SearchHuntMemory(ctx, HuntMemoryQuery{RootDomain: "mem2.test"})
	if err != nil {
		t.Fatal(err)
	}
	// Both hosts sit under mem2.test: shop has two rows (idor, xss), other has one.
	if len(all) != 3 {
		t.Fatalf("root-domain search = %d rows, want 3", len(all))
	}
	// Dead ends only, ranked by failures.
	dead, err := d.SearchHuntMemory(ctx, HuntMemoryQuery{Host: "shop.mem2.test", OnlyDead: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(dead) != 1 || dead[0].Technique != "id swap" {
		t.Fatalf("dead ends = %+v, want the failed id swap", dead)
	}
	// Wins only.
	won, err := d.SearchHuntMemory(ctx, HuntMemoryQuery{Host: "shop.mem2.test", OnlyWorked: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(won) != 1 || won[0].VulnClass != "xss" {
		t.Fatalf("wins = %+v, want the stored xss", won)
	}
	// Another host's lesson must not leak in.
	foreign, err := d.SearchHuntMemory(ctx, HuntMemoryQuery{Host: "other.mem2.test"})
	if err != nil {
		t.Fatal(err)
	}
	if len(foreign) != 1 || foreign[0].ScopeHost != "other.mem2.test" {
		t.Fatalf("foreign host search = %+v", foreign)
	}
}

// TestRecordHuntMemoryRejectsBadInput: a missing host or unknown outcome must fail loudly so
// a caller cannot silently create unattributable memory.
func TestRecordHuntMemoryRejectsBadInput(t *testing.T) {
	d := costDB(t)
	ctx := context.Background()
	if err := d.RecordHuntMemory(ctx, HuntMemoryEntry{Outcome: HuntFailed}); err == nil {
		t.Fatal("a missing host must be rejected")
	}
	if err := d.RecordHuntMemory(ctx, HuntMemoryEntry{ScopeHost: "a.test", Outcome: "meh"}); err == nil {
		t.Fatal("an unknown outcome must be rejected")
	}
}

// TestHuntHostsForAssets: memory scope comes from the assets an intent/finding touched,
// normalized to hostnames.
func TestHuntHostsForAssets(t *testing.T) {
	d := costDB(t)
	ctx := context.Background()
	if _, err := d.Exec(`INSERT INTO assets (type, domain, root_domain) VALUES ('subdomain','a.example.com','example.com')`); err != nil {
		t.Fatal(err)
	}
	var idA int64
	if err := d.QueryRow(`SELECT id FROM assets WHERE domain='a.example.com'`).Scan(&idA); err != nil {
		t.Fatal(err)
	}
	hosts, err := d.HuntHostsForAssets(ctx, []int64{idA, idA})
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || hosts[0] != "a.example.com" {
		t.Fatalf("hosts = %v, want the deduped host", hosts)
	}
}

// A cluster is the approach, not the phrasing: variants of one technique must land in the
// same bucket while genuinely different techniques do not.
func TestTechniqueClusterCollapsesPhrasings(t *testing.T) {
	cases := []struct{ class, technique, want string }{
		{"sql injection", "time-based blind SQLi on the product id", "sqli/time-based"},
		{"sqli", "blind sqli via pg_sleep(8) in search", "sqli/time-based"},
		{"SQL injection", "boolean-based oracle on the coupon code", "sqli/boolean"},
		{"ssrf", "oob callback from the image importer", "ssrf/oob"},
		{"SSRF", "DNS exfil through the pdf renderer", "ssrf/dns"},
		{"xxe", "external DTD fetched out of band", "xxe/oob"},
		{"command injection", "blind OS command injection via ping", "cmdi/blind"},
		{"rce", "log4j jndi lookup", "cmdi/oob"},
		{"ssti", "blind template injection in the editor", "ssti/blind"},
		{"xss", "stored XSS in the admin comment", "xss/stored"},
		{"xss", "reflected XSS on the login page", "xss/reflected"},
		{"idor", "sequential id enumeration on /invoice", "idor/enumerable"},
		// Unknown class still clusters on its own name, and a nameless entry is "other".
		{"business logic", "coupon stacking", "business-logic"},
		{"", "", "other"},
	}
	for _, c := range cases {
		if got := TechniqueCluster(c.class, c.technique); got != c.want {
			t.Errorf("TechniqueCluster(%q, %q) = %q, want %q", c.class, c.technique, got, c.want)
		}
	}
}

// memoryTestDB gives these tests a schema-ready handle and a per-run host, cleaning up the
// rows they create (the scratch database is shared by the package).
func memoryTestDB(t *testing.T) (*DB, context.Context, string) {
	t.Helper()
	d := costDB(t)
	host := fmt.Sprintf("mem-%d.test", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM hunt_memory WHERE scope_host = $1 OR scope_host = $2`, host, "other."+host)
	})
	return d, context.Background(), host
}

// Recall by cluster is what makes three phrasings of one dead end read as one dead end.
func TestHuntMemoryClustersSumVariants(t *testing.T) {
	d, ctx, host := memoryTestDB(t)
	entries := []HuntMemoryEntry{
		{ScopeHost: host, VulnClass: "sql injection", Technique: "time-based blind sqli on the id", Outcome: HuntFailed, Note: "8s delay did not reproduce", TaskID: 0},
		{ScopeHost: host, VulnClass: "sql injection", Technique: "blind sqli via pg_sleep in search", Outcome: HuntFailed, Note: "no delay", TaskID: 0},
		{ScopeHost: host, VulnClass: "sqli", Technique: "time-based injection on the coupon", Outcome: HuntWorked, Note: "extracted the version", TaskID: 0},
		{ScopeHost: host, VulnClass: "xss", Technique: "stored XSS in the admin comment", Outcome: HuntWorked, Note: "executed", TaskID: 0},
	}
	for _, e := range entries {
		if err := d.RecordHuntMemory(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	clusters, err := d.SearchHuntMemoryClusters(ctx, HuntMemoryQuery{Host: host})
	if err != nil {
		t.Fatal(err)
	}
	byCluster := map[string]HuntMemoryCluster{}
	for _, c := range clusters {
		byCluster[c.Cluster] = c
	}
	sqli, ok := byCluster["sqli/time-based"]
	if !ok {
		t.Fatalf("no sqli/time-based cluster in %+v", clusters)
	}
	if sqli.Attempts != 3 || sqli.Successes != 1 || sqli.Failures != 2 || sqli.Variants != 3 {
		t.Fatalf("sqli/time-based aggregate = %+v, want 3 attempts (1 worked, 2 failed) across 3 variants", sqli)
	}
	if sqli.LastOutcome != HuntWorked {
		t.Fatalf("last outcome = %q, want the newest row's (worked)", sqli.LastOutcome)
	}
	if xss, ok := byCluster["xss/stored"]; !ok || xss.Attempts != 1 {
		t.Fatalf("stored xss cluster = %+v (present=%v), want one attempt", xss, ok)
	}
	// only_worked / only_dead_ends judge the SUMS, not the individual rows.
	worked, err := d.SearchHuntMemoryClusters(ctx, HuntMemoryQuery{Host: host, OnlyWorked: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(worked) != 2 {
		t.Fatalf("only_worked clusters = %+v, want both clusters with a success", worked)
	}
	dead, err := d.SearchHuntMemoryClusters(ctx, HuntMemoryQuery{Host: host, OnlyDead: true})
	if err != nil {
		t.Fatal(err)
	}
	// The time-based sum is 2 failures against 1 success, so it counts as dead even though
	// its newest row worked; the stored-xss cluster (1 success, 0 failures) does not.
	if len(dead) != 1 || dead[0].Cluster != "sqli/time-based" {
		t.Fatalf("only_dead_ends clusters = %+v, want just sqli/time-based", dead)
	}
}

// TTL prune: a row untouched past the retention window is deleted, a fresh one is not.
func TestPruneHuntMemoryByAge(t *testing.T) {
	d, ctx, host := memoryTestDB(t)
	if err := d.RecordHuntMemory(ctx, HuntMemoryEntry{ScopeHost: host, VulnClass: "ssrf", Technique: "oob callback", Outcome: HuntFailed}); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordHuntMemory(ctx, HuntMemoryEntry{ScopeHost: host, VulnClass: "ssrf", Technique: "dns exfil", Outcome: HuntFailed}); err != nil {
		t.Fatal(err)
	}
	// Age one row far past the window without touching the other.
	if _, err := d.ExecContext(ctx, `UPDATE hunt_memory SET updated_at = now() - interval '200 days'
		WHERE scope_host = $1 AND technique = 'oob callback'`, host); err != nil {
		t.Fatal(err)
	}
	deleted, err := d.PruneHuntMemory(ctx, 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if deleted < 1 {
		t.Fatalf("pruned %d rows, want at least the aged one", deleted)
	}
	rows, err := d.SearchHuntMemory(ctx, HuntMemoryQuery{Host: host})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Technique != "dns exfil" {
		t.Fatalf("after TTL prune rows = %+v, want only the fresh one", rows)
	}
	// A non-positive retention is a programming error, not "delete everything".
	if _, err := d.PruneHuntMemory(ctx, 0); err == nil {
		t.Fatal("PruneHuntMemory(0) must refuse rather than mean 'delete all'")
	}
}

// The row cap keeps the newest rows and deletes the overflow, so volume is bounded
// independently of age.
func TestPruneHuntMemoryToLimit(t *testing.T) {
	d, ctx, host := memoryTestDB(t)
	// The cap is GLOBAL, so the fixture's rows must be the newest in the shared scratch
	// database or another test's row is what survives: the timestamps are therefore set
	// slightly in the FUTURE (a test-only value, never written by the product), oldest first.
	for i := 0; i < 5; i++ {
		tech := fmt.Sprintf("technique-%d", i)
		if err := d.RecordHuntMemory(ctx, HuntMemoryEntry{ScopeHost: host, VulnClass: "xss", Technique: tech, Outcome: HuntFailed}); err != nil {
			t.Fatal(err)
		}
		if _, err := d.ExecContext(ctx, `UPDATE hunt_memory SET updated_at = now() + make_interval(mins => $2)
			WHERE scope_host = $1 AND technique = $3`, host, i+1, tech); err != nil {
			t.Fatal(err)
		}
	}
	// Only the rows of this test are in scope for the cap: total rows in a shared scratch
	// database are not, so cap relative to what exists now.
	var before int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM hunt_memory WHERE scope_host = $1`, host).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if before != 5 {
		t.Fatalf("seeded %d rows, want 5", before)
	}
	if _, err := d.PruneHuntMemoryToLimit(ctx, 2); err != nil {
		t.Fatal(err)
	}
	rows, err := d.SearchHuntMemory(ctx, HuntMemoryQuery{Host: host, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows after cap = %d (%+v), want 2", len(rows), rows)
	}
	if rows[0].Technique != "technique-4" || rows[1].Technique != "technique-3" {
		t.Fatalf("cap kept %+v, want the two newest", rows)
	}
	if _, err := d.PruneHuntMemoryToLimit(ctx, -1); err == nil {
		t.Fatal("PruneHuntMemoryToLimit(-1) must refuse")
	}
}

// The backfill is the repair path for rows written before the column existed; it must fill
// them, count them, and be a no-op on a second run.
func TestBackfillHuntMemoryClusters(t *testing.T) {
	d, ctx, host := memoryTestDB(t)
	if _, err := d.ExecContext(ctx, `INSERT INTO hunt_memory (scope_host, vuln_class, technique, technique_cluster, attempts, successes, failures, last_outcome)
		VALUES ($1,'SQL injection','time-based blind sqli','',1,0,1,'failed'), ($2,'ssrf','oob callback','',1,1,0,'worked')`,
		host, host); err != nil {
		t.Fatal(err)
	}
	conn, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	n, err := BackfillHuntMemoryClusters(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("backfilled %d rows, want 2", n)
	}
	if again, err := BackfillHuntMemoryClusters(ctx, conn); err != nil || again != 0 {
		t.Fatalf("second backfill = %d, %v; want 0, nil", again, err)
	}
	rows, err := d.QueryContext(ctx, `SELECT technique_cluster FROM hunt_memory WHERE scope_host = $1 ORDER BY technique_cluster`, host)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var clusters []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		clusters = append(clusters, c)
	}
	want := []string{"sqli/time-based", "ssrf/oob"}
	if len(clusters) != len(want) || clusters[0] != want[0] || clusters[1] != want[1] {
		t.Fatalf("clusters after backfill = %v, want %v", clusters, want)
	}
}
