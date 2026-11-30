package server

import (
	"strings"
	"testing"

	pgdb "obsidra/db"
)

func TestBrowserUAForLeaseAppliesTaskSuffix(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTaskWithOptions(`Program requires you to append the string "(h1)" to your user-agent.`, "test", pgdb.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	id, _ := parseTaskID(task.ID)
	got := browserUAForLease(m.pg, pgdb.BrowserLease{TaskID: id})
	if !strings.HasSuffix(got, " (h1)") {
		t.Fatalf("browser UA %q lacks the task suffix", got)
	}
	plain, err := m.CreateTaskWithOptions("no user-agent rule", "test", pgdb.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(plain.ID, DeleteTaskOptions{}) })
	pid, _ := parseTaskID(plain.ID)
	if got := browserUAForLease(m.pg, pgdb.BrowserLease{TaskID: pid}); strings.Contains(got, "(h1)") {
		t.Fatalf("browser UA %q gained a suffix without a rule", got)
	}
}
