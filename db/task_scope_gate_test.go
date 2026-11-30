package db

import (
	"testing"
	"time"
)

// Review finding p1-accounts-06(a): the account tool now asks the store whether a
// task's declared scope covers a host. A task with no declared scope allows
// everything (scope here is the operator's declared target set, and the system widens
// it as a run explores, so empty means "not declared yet"), and a task that HAS
// declared scope is enforced.
func TestTaskAllowsHostFollowsTheDeclaredScope(t *testing.T) {
	d := openSchemaTestDB(t)
	stamp := time.Now().UnixNano()
	task, err := d.CreateTask("scope gate", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	taskID := task.ID
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, taskID) })
	as := d.Assets()

	// No declared scope: permissive.
	if allowed, err := as.TaskAllowsHost(taskID, "anything.example"); err != nil || !allowed {
		t.Fatalf("a task with no declared scope must allow the host: allowed=%v err=%v", allowed, err)
	}

	domain := "scoped-" + itoaTest(stamp) + ".example"
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, domain) VALUES($1,'root_domain',$2)`, taskID, domain); err != nil {
		t.Fatalf("insert scope: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM task_scope WHERE task_id=$1`, taskID) })

	cases := map[string]bool{
		domain:                true,
		"www." + domain:       true,
		"a.b." + domain:       true,
		"other.example":       false,
		domain + ".evil.test": false,
	}
	for host, want := range cases {
		got, err := as.TaskAllowsHost(taskID, host)
		if err != nil {
			t.Fatalf("host %q: %v", host, err)
		}
		if got != want {
			t.Fatalf("host %q allowed = %v, want %v", host, got, want)
		}
	}
}

// itoaTest formats an int64 without importing strconv in the test file.
func itoaTest(value int64) string {
	if value == 0 {
		return "0"
	}
	digits := ""
	for value > 0 {
		digits = string(rune('0'+value%10)) + digits
		value /= 10
	}
	return digits
}
