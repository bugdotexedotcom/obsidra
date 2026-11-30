package db

import "testing"

// TestAddAutoScopeRefusesForeignAsset replays the incident that motivated this
// guard: on the vulnbank task, a worker pre-run auto-scoped assets whose ids came
// from unrelated tasks (AIG / Visa), the coverage query then listed them as
// in-scope, and the planner sent real requests to an AIG host. Auto-discovery may
// never widen a task's authorized scope sideways.
func TestAddAutoScopeRefusesForeignAsset(t *testing.T) {
	d := openSchemaTestDB(t)
	task, err := d.CreateTask("auto scope guard", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	taskID := task.ID
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, taskID) })
	as := d.Assets()

	own := "guard-own.invalid"
	if _, err := as.AddAgentScope(taskID, "root_domain", own, "incident replay", "manual"); err != nil {
		t.Fatalf("declare own scope: %v", err)
	}

	// The two shapes that leaked: a domain asset and an IP asset owned by other tasks.
	if err := as.AddAutoScope(taskID, "subdomain", "www-472.aig.invalid", "", ""); err != nil {
		t.Fatalf("auto-scope foreign subdomain: %v", err)
	}
	if err := as.AddAutoScope(taskID, "ip", "", "", "203.0.113.9"); err != nil {
		t.Fatalf("auto-scope foreign ip: %v", err)
	}
	// Service/endpoint assets with an IP-literal host take the ip fallback too.
	if err := as.AddAutoScope(taskID, "service", "", "http://198.51.100.7/admin", "198.51.100.7"); err != nil {
		t.Fatalf("auto-scope foreign ip-literal service: %v", err)
	}
	foreignHost := "www-472.aig.invalid"
	if allowed, err := as.TaskAllowsHostAuthorized(taskID, foreignHost); err != nil || allowed {
		t.Fatalf("foreign host %s must stay unauthorized: allowed=%v err=%v", foreignHost, allowed, err)
	}
	rows, err := as.ListTaskScope(taskID)
	if err != nil {
		t.Fatalf("list scope: %v", err)
	}
	for _, r := range rows {
		if r.Kind == "subdomain" && r.Domain == foreignHost {
			t.Fatalf("foreign host got a scope row anyway: %+v", r)
		}
		if r.Kind == "ip" && (r.Net == "203.0.113.9/32" || r.Net == "198.51.100.7/32") {
			t.Fatalf("foreign ip got a scope row anyway: %+v", r)
		}
	}

	// The task's own discovery still narrows its scope (that is the feature).
	if err := as.AddAutoScope(taskID, "subdomain", "api."+own, "", ""); err != nil {
		t.Fatalf("auto-scope own subdomain: %v", err)
	}
	if allowed, err := as.TaskAllowsHostAuthorized(taskID, "api."+own); err != nil || !allowed {
		t.Fatalf("own discovered subdomain must be authorized: allowed=%v err=%v", allowed, err)
	}
}

// TestAuthorizedCheckIgnoresLegacyAutoRows pins the read side: rows accumulated by
// the old permissive auto-scope are still in the table for existing databases, and
// they must not authorize egress once authorized scope exists.
func TestAuthorizedCheckIgnoresLegacyAutoRows(t *testing.T) {
	d := openSchemaTestDB(t)
	task, err := d.CreateTask("authorized read", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	taskID := task.ID
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM task_scope WHERE task_id=$1`, taskID) })
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, taskID) })
	as := d.Assets()

	if _, err := as.AddAgentScope(taskID, "root_domain", "auth-own.invalid", "", "manual"); err != nil {
		t.Fatalf("declare own scope: %v", err)
	}
	// Simulate the legacy row the old worker wrote directly.
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, domain, source) VALUES($1,'subdomain','legacy-aig.invalid','auto')`, taskID); err != nil {
		t.Fatalf("insert legacy auto row: %v", err)
	}
	if allowed, err := as.TaskAllowsHost(taskID, "legacy-aig.invalid"); err != nil || !allowed {
		t.Fatalf("TaskAllowsHost keeps the historical meaning (auto rows count): allowed=%v err=%v", allowed, err)
	}
	if allowed, err := as.TaskAllowsHostAuthorized(taskID, "legacy-aig.invalid"); err != nil || allowed {
		t.Fatalf("authorized check must ignore source=auto rows: allowed=%v err=%v", allowed, err)
	}
}

// TestScopeMutationsAreAudited covers the accidental-mutation problem: before the
// audit trigger, a scope row could appear with no record of who wrote it or why.
func TestScopeMutationsAreAudited(t *testing.T) {
	d := openSchemaTestDB(t)
	task, err := d.CreateTask("scope audit", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	taskID := task.ID
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM task_scope WHERE task_id=$1`, taskID) })
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM task_scope_audit WHERE task_id=$1`, taskID) })
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, taskID) })
	as := d.Assets()

	if _, err := as.AddAgentScope(taskID, "root_domain", "audit-own.invalid", "declared by agent", "agent"); err != nil {
		t.Fatalf("agent scope: %v", err)
	}
	rows, err := as.ListTaskScope(taskID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("list scope: rows=%+v err=%v", rows, err)
	}
	agentScopeID := rows[0].ID
	if err := as.AddAutoScope(taskID, "subdomain", "api.audit-own.invalid", "", ""); err != nil {
		t.Fatalf("auto scope: %v", err)
	}
	if _, err := as.DeleteTaskScope(taskID, agentScopeID); err != nil {
		t.Fatalf("delete scope: %v", err)
	}

	audit, err := as.ListTaskScopeAudit(taskID, 0)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(audit) != 3 {
		t.Fatalf("audit rows = %d, want 3 (agent add, auto add, operator remove): %+v", len(audit), audit)
	}
	// Newest first: remove, auto add, agent add.
	if audit[0].Action != "remove" || audit[0].Actor != "operator" {
		t.Errorf("delete audit = %+v, want action=remove actor=operator", audit[0])
	}
	if audit[1].Action != "add" || audit[1].Actor != "discovery" || audit[1].Source != "auto" {
		t.Errorf("auto audit = %+v, want add/discovery/source=auto", audit[1])
	}
	if audit[2].Action != "add" || audit[2].Actor != "agent" || audit[2].Reason != "declared by agent" {
		t.Errorf("agent audit = %+v, want add/agent with reason", audit[2])
	}
}

// TestAssetScopeHost pins the host derivation the anchor validation uses.
func TestAssetScopeHost(t *testing.T) {
	cases := []struct {
		a    *Asset
		want string
	}{
		{&Asset{Type: "subdomain", Domain: "WWW.Example.COM."}, "www.example.com"},
		{&Asset{Type: "root_domain", Domain: "example.com"}, "example.com"},
		{&Asset{Type: "service", URL: "https://api.example.com:8443/login"}, "api.example.com"},
		{&Asset{Type: "endpoint", Domain: "app.example.com"}, "app.example.com"},
		{&Asset{Type: "ip", IP: "203.0.113.7"}, "203.0.113.7"},
		{&Asset{Type: "app", BundleID: "com.example.app"}, ""},
	}
	for _, c := range cases {
		if got := c.a.ScopeHost(); got != c.want {
			t.Errorf("%+v.ScopeHost() = %q, want %q", c.a, got, c.want)
		}
	}
}

// TestAuthorizedCheckHonorsKeywordHostGlob replays the task-489 friction: the
// planner declared goal-enumerated wildcard targets as keyword rows
// ("prod-*.nu.com.mx"), but the authorized check had no keyword branch, so every
// host under the declared wildcard was refused by the egress gate and by
// AddAutoScope (30 refusals in ten minutes on a live task). A declared host glob
// must authorize its matching hosts and only those.
func TestAuthorizedCheckHonorsKeywordHostGlob(t *testing.T) {
	d := openSchemaTestDB(t)
	task, err := d.CreateTask("keyword glob scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	taskID := task.ID
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM task_scope WHERE task_id=$1`, taskID) })
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, taskID) })
	as := d.Assets()

	if _, err := as.AddAgentScope(taskID, "root_domain", "nubank.com.br", "", "agent"); err != nil {
		t.Fatalf("declare root domain: %v", err)
	}
	if _, err := as.AddAgentScope(taskID, "keyword", "prod-*.nu.com.mx", "goal-enumerated wildcard", "agent"); err != nil {
		t.Fatalf("declare keyword glob: %v", err)
	}

	// Hosts under the declared wildcard are authorized — including one whose
	// leftmost label itself contains a dot.
	for _, host := range []string{
		"prod-global-auth.nu.com.mx",
		"prod-global-customs.prod-waf.nu.com.mx",
	} {
		if allowed, err := as.TaskAllowsHostAuthorized(taskID, host); err != nil || !allowed {
			t.Fatalf("declared wildcard must authorize %s: allowed=%v err=%v", host, allowed, err)
		}
	}
	// A sibling domain the glob does not cover stays denied.
	if allowed, err := as.TaskAllowsHostAuthorized(taskID, "prod-global-auth.nu.com.co"); err != nil || allowed {
		t.Fatalf("host outside the declared wildcard must stay denied: allowed=%v err=%v", allowed, err)
	}

	// Discovery of a host inside the declared wildcard is recorded, not refused.
	if err := as.AddAutoScope(taskID, "subdomain", "prod-global-auth.nu.com.mx", "", ""); err != nil {
		t.Fatalf("auto-scope declared-wildcard host: %v", err)
	}
	rows, err := as.ListTaskScope(taskID)
	if err != nil {
		t.Fatalf("list scope: %v", err)
	}
	found := false
	for _, r := range rows {
		if r.Kind == "subdomain" && r.Domain == "prod-global-auth.nu.com.mx" {
			found = true
		}
	}
	if !found {
		t.Fatalf("declared-wildcard host did not get its discovery row: %+v", rows)
	}

	// A non-host keyword (company filter) must not authorize anything by accident.
	if _, err := as.AddAgentScope(taskID, "keyword", "Acme Security", "", "agent"); err != nil {
		t.Fatalf("declare company keyword: %v", err)
	}
	if allowed, err := as.TaskAllowsHostAuthorized(taskID, "acme.security"); err != nil || allowed {
		t.Fatalf("company keyword must not authorize a host: allowed=%v err=%v", allowed, err)
	}
}
