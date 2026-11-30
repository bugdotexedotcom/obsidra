package db

import "testing"

// TestExtractDependencyHostsFromRealHeaders uses the exact realm header observed on
// cert-api.portal.vipprefered.com/logs (401) plus a CSP allow-list.
func TestExtractDependencyHostsFromRealHeaders(t *testing.T) {
	headers := map[string][]string{
		// Exact shape captured on cert-api.portal.vipprefered.com/logs (401).
		"Www-Authenticate": {`AzureApiManagementKey realm="https://apim-api-cert-eus2-001.azure-api.net/logs",name="Ocp-Apim-Subscription-Key",type="header"`},
		"Content-Security-Policy": {
			"default-src 'self'; connect-src 'self' https://api.portal.vipprefered.com; img-src https://cdn.example.test",
		},
		"Location":                    {"https://login.example.test/signin"},
		"Access-Control-Allow-Origin": {"https://portal.vipprefered.com"},
	}
	hits := ExtractDependencyHosts(headers, "cert-api.portal.vipprefered.com")
	got := map[string]string{}
	for _, h := range hits {
		got[h.Host] = h.Provenance
	}
	want := map[string]string{
		"apim-api-cert-eus2-001.azure-api.net": "www-authenticate realm",
		"api.portal.vipprefered.com":           "content-security-policy",
		"cdn.example.test":                     "content-security-policy",
		"login.example.test":                   "location redirect",
		"portal.vipprefered.com":               "cors allow-origin",
	}
	for host, prov := range want {
		if got[host] != prov {
			t.Fatalf("dependency %s = %q, want provenance %q (all=%v)", host, got[host], prov, got)
		}
	}
	if _, ok := got["cert-api.portal.vipprefered.com"]; ok {
		t.Fatal("source host must not be recorded as its own dependency")
	}
	// The APIM challenge carries the accession contract the prober needs.
	var apim *DependencyHit
	for i := range hits {
		if hits[i].Host == "apim-api-cert-eus2-001.azure-api.net" {
			apim = &hits[i]
		}
	}
	if apim == nil || apim.Gateway != "apim" || apim.AccessionHeader != "Ocp-Apim-Subscription-Key" || apim.RealmPath != "/logs" {
		t.Fatalf("accession contract = %+v", apim)
	}
}

func TestIngestDependencyHostsIsIdempotent(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("deps", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h := map[string][]string{"Www-Authenticate": {`AzureApiManagementKey realm=apim-api-cert-eus2-001.azure-api.net/logs`}}
	n, err := d.IngestDependencyHosts(task.ID, "cert-api.portal.vipprefered.com", h)
	if err != nil || n != 1 {
		t.Fatalf("first ingest = %d,%v want 1", n, err)
	}
	n, err = d.IngestDependencyHosts(task.ID, "cert-api.portal.vipprefered.com", h)
	if err != nil || n != 0 {
		t.Fatalf("second ingest = %d,%v want 0", n, err)
	}
}

// TestExtractDependencyHostsUnquotedRealm covers the unquoted realm+path variant that
// also appears in captured traffic, and wildcard CORS that is not a host.
func TestExtractDependencyHostsUnquotedRealm(t *testing.T) {
	hits := ExtractDependencyHosts(map[string][]string{
		"Www-Authenticate":            {`AzureApiManagementKey realm=apim-api-cert-eus2-001.azure-api.net/logs`},
		"Access-Control-Allow-Origin": {"*"},
	}, "cert-api.portal.vipprefered.com")
	if len(hits) != 1 || hits[0].Host != "apim-api-cert-eus2-001.azure-api.net" {
		t.Fatalf("unquoted realm hits = %+v", hits)
	}
}

// TestExtractDependencyHostsNoAccessionWithoutChallenge: a dependency learned from a
// redirect/CORS has no gateway contract and must not claim one.
func TestExtractDependencyHostsNoAccessionWithoutChallenge(t *testing.T) {
	hits := ExtractDependencyHosts(map[string][]string{
		"Location": {"https://login.example.test/signin"},
	}, "app.example.test")
	if len(hits) != 1 || hits[0].Gateway != "" || hits[0].AccessionHeader != "" || hits[0].RealmPath != "" {
		t.Fatalf("unexpected accession on plain redirect: %+v", hits)
	}
}

// TestDependencyClosureIsTransitive: a dependency of a dependency is reachable
// from the in-scope entry host, materialized with depth/root/path, and still
// subject to explicit exclusions.
func TestDependencyClosureIsTransitive(t *testing.T) {
	d := openScratchDB(t, "_deps_it")
	task, err := d.CreateTaskWithOptions("closure", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	// Only the entry host is declared: the two dependency hops are authorized by the
	// closure, not by a scope row (and no scope row means the permissive "declared
	// scope not yet known" branch would mask the check).
	if _, err := d.Assets().AddAgentScope(task.ID, "subdomain", "app.example.test", "declared entry host", "manual"); err != nil {
		t.Fatal(err)
	}

	// Entry host -> API gateway -> identity host, discovered in two responses.
	if _, err := d.IngestDependencyHosts(task.ID, "app.example.test", map[string][]string{
		"Content-Security-Policy": {"connect-src https://api.example.test"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.IngestDependencyHosts(task.ID, "api.example.test", map[string][]string{
		"Content-Security-Policy": {"connect-src https://id.example.test"},
	}); err != nil {
		t.Fatal(err)
	}

	rows, err := d.Query(`SELECT host, depth, root_host, path FROM task_dependency_closure WHERE task_id=$1 ORDER BY depth`, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]struct {
		depth int
		root  string
		path  string
	}{}
	for rows.Next() {
		var host, root, path string
		var depth int
		if err := rows.Scan(&host, &depth, &root, &path); err != nil {
			t.Fatal(err)
		}
		got[host] = struct {
			depth int
			root  string
			path  string
		}{depth, root, path}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("closure rows = %v, want api + id", got)
	}
	if g := got["api.example.test"]; g.depth != 1 || g.root != "app.example.test" {
		t.Fatalf("direct dependency row = %+v", g)
	}
	if g := got["id.example.test"]; g.depth != 2 || g.root != "app.example.test" || g.path != "app.example.test > api.example.test > id.example.test" {
		t.Fatalf("second-hop dependency row = %+v", g)
	}

	// The egress authorization fallback reads the closure: the second hop is reachable.
	ok, err := d.Assets().TaskAllowsHostAuthorized(task.ID, "id.example.test")
	if err != nil || !ok {
		t.Fatalf("second-hop dependency authorized = %v, %v; want true", ok, err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope_exclusion(task_id, domain, reason) VALUES ($1,'id.example.test','excluded chain hop')`, task.ID); err != nil {
		t.Fatal(err)
	}
	ok, err = d.Assets().TaskAllowsHostAuthorized(task.ID, "id.example.test")
	if err != nil || ok {
		t.Fatalf("excluded dependency authorized = %v, %v; want false", ok, err)
	}
}

// TestDependencyClosureIgnoresCycles: a component with no entry host (every node is
// a dependency of another) contributes no authorization instead of guessing.
func TestDependencyClosureIgnoresCycles(t *testing.T) {
	d := openScratchDB(t, "_deps_it")
	task, err := d.CreateTaskWithOptions("closure cycle", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.Exec(`INSERT INTO task_dependency_host(task_id, host, source_host) VALUES ($1,'a.example.test','b.example.test'),($1,'b.example.test','a.example.test')`, task.ID); err != nil {
		t.Fatal(err)
	}
	n, err := d.RecomputeDependencyClosure(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("cycle-only component produced %d closure rows, want 0", n)
	}
}
