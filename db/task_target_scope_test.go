package db

import "testing"

// TestTaskTargetScope: the task input defines the target boundary. A single host never
// authorizes its subdomains; a wildcard does; an APK-only input authorizes no host at all.
// Discovery must not widen any of these (AddAutoScope is refused and records nothing).
func TestTaskTargetScope(t *testing.T) {
	d := openSchemaTestDB(t)
	as := d.Assets()
	mk := func(desc string) int64 {
		task, err := d.CreateTask(desc, "goal", nil, 0, 0)
		if err != nil {
			t.Fatalf("create task: %v", err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
		return task.ID
	}

	single := mk("Test example.com for IDOR")
	if ok, _ := as.TaskAllowsHostAuthorized(single, "example.com"); !ok {
		t.Fatal("single target host must be authorized")
	}
	if ok, _ := as.TaskAllowsHostAuthorized(single, "api.example.com"); ok {
		t.Fatal("single target must not authorize a subdomain")
	}
	_ = as.AddAutoScope(single, "subdomain", "api.example.com", "", "")
	if rows, err := as.ListTaskScope(single); err != nil {
		t.Fatal(err)
	} else {
		for _, r := range rows {
			if r.Domain == "api.example.com" {
				t.Fatal("discovery widened a single-target task scope")
			}
		}
	}

	// Essential dependency: the SPA on example.com calls an API on a third-party host.
	// It is denied until declared, then allowed as an exact host; siblings stay denied.
	depHost := "target.api.example.railway.app"
	if ok, _ := as.TaskAllowsHostAuthorized(single, depHost); ok {
		t.Fatal("dependency host authorized before declaration")
	}
	if _, err := as.AddTaskDependencyScope(single, depHost, "bundle: https://target.api.example.railway.app/api"); err != nil {
		t.Fatalf("declare dependency: %v", err)
	}
	if ok, _ := as.TaskAllowsHostAuthorized(single, depHost); !ok {
		t.Fatal("declared essential dependency must be authorized")
	}
	if ok, _ := as.TaskAllowsHostAuthorized(single, "other.railway.app"); ok {
		t.Fatal("a dependency must not authorize its siblings")
	}

	wild := mk("Scope: *.example.com, test authz")
	if ok, _ := as.TaskAllowsHostAuthorized(wild, "api.example.com"); !ok {
		t.Fatal("wildcard must authorize its subdomains")
	}
	if ok, _ := as.TaskAllowsHostAuthorized(wild, "other.net"); ok {
		t.Fatal("wildcard must not authorize outside the subtree")
	}

	apkOnly := mk("Authorized lab APK: /app/data/uploads/AtomStore.apk")
	if ok, _ := as.TaskAllowsHostAuthorized(apkOnly, "store.atom.com.mm"); ok {
		t.Fatal("an APK-only task must not authorize its backend hosts")
	}
	_ = as.AddAutoScope(apkOnly, "subdomain", "enterpriseselfcare.atom.com.mm", "", "")
	if rows, err := as.ListTaskScope(apkOnly); err != nil {
		t.Fatal(err)
	} else if len(rows) != 0 {
		t.Fatalf("APK-only task gained scope rows from discovery: %+v", rows)
	}
}
