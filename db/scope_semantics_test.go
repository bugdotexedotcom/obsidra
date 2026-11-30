package db

import "testing"

// TestScopeMatcherWildcardVsExactHost pins the program-scope rule in the reachability
// gate: root_domain (wildcard program asset) covers the tree, subdomain covers exactly
// that host, and an explicit exclusion overrides either.
func TestScopeMatcherWildcardVsExactHost(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("scope-match", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if _, err := as.AddAgentScope(task.ID, "subdomain", "app.example.test", "declared host", "manual"); err != nil {
		t.Fatal(err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "app.example.test"); err != nil || !ok {
		t.Fatalf("exact declared host must be allowed: %v %v", ok, err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "evil.app.example.test"); err != nil || ok {
		t.Fatalf("a subdomain of a non-wildcard declared host must stay out: %v %v", ok, err)
	}
	if _, err := as.AddAgentScope(task.ID, "root_domain", "wild.example.test", "wildcard asset", "manual"); err != nil {
		t.Fatal(err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "deep.child.wild.example.test"); err != nil || !ok {
		t.Fatalf("wildcard root domain must cover the tree: %v %v", ok, err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope_exclusion (task_id, domain, reason) VALUES ($1,'app.example.test','explicit exclusion')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "app.example.test"); err != nil || ok {
		t.Fatalf("excluded host must be denied even when declared: %v %v", ok, err)
	}
}

// TestDependencyHostIsReachableButNotAnAssetRow: a dependency learned from a target's
// response is reachable through the gate, while an explicitly excluded host stays denied.
func TestDependencyHostIsReachableButNotAnAssetRow(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("dep-gate", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if _, err := as.AddAgentScope(task.ID, "subdomain", "cert-api.portal.example.test", "declared", "manual"); err != nil {
		t.Fatal(err)
	}
	headers := map[string][]string{"Www-Authenticate": {`AzureApiManagementKey realm="https://apim-api-cert-eus2-001.azure-api.net/logs",name="Ocp-Apim-Subscription-Key"`}}
	if _, err := d.IngestDependencyHosts(task.ID, "cert-api.portal.example.test", headers); err != nil {
		t.Fatal(err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "apim-api-cert-eus2-001.azure-api.net"); err != nil || !ok {
		t.Fatalf("learned dependency host must be reachable: %v %v", ok, err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "unrelated.example.test"); err != nil || ok {
		t.Fatalf("a non-dependency host must stay denied: %v %v", ok, err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope_exclusion (task_id, domain, reason) VALUES ($1,'apim-api-cert-eus2-001.azure-api.net','excluded dependency')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "apim-api-cert-eus2-001.azure-api.net"); err != nil || ok {
		t.Fatalf("an excluded dependency must be denied: %v %v", ok, err)
	}
}
