package db

import "testing"

// TestTaskEgressProxiesPersist: a task's pool is stored normalised, comes back
// parsed, and defaults empty so the instance-wide pool still applies.
func TestTaskEgressProxiesPersist(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("egress", "goal", TaskCreateOptions{
		EgressProxies: []string{" http://p1:8080 ", "", "socks5://p2:1080"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if task.EgressProxies != "http://p1:8080,socks5://p2:1080" {
		t.Fatalf("stored pool = %q", task.EgressProxies)
	}
	got, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.EgressProxies != task.EgressProxies {
		t.Fatalf("reloaded pool = %q, want %q", got.EgressProxies, task.EgressProxies)
	}
	if parsed := ParseEgressProxies(got.EgressProxies); len(parsed) != 2 || parsed[0] != "http://p1:8080" {
		t.Fatalf("parsed = %v", parsed)
	}
	plain, err := d.CreateTaskWithOptions("direct", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if plain.EgressProxies != "" || ParseEgressProxies(plain.EgressProxies) != nil {
		t.Fatalf("default pool = %q", plain.EgressProxies)
	}
}
