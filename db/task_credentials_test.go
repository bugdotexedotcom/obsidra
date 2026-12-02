package db

import (
	"strings"
	"testing"
)

// TestTaskCredentialUpsertRoundTrip: an agent re-registering the same account
// overwrites the password in place instead of piling up rows, and the stored value
// is sealed at rest whenever a master key is configured.
func TestTaskCredentialUpsertRoundTrip(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("creds", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	first, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "target.test", Username: "hunter@wearehackerone.com", Password: "S3cret-first", Source: "agent",
	})
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if first.ID == 0 || first.Password != "S3cret-first" || first.Source != "agent" {
		t.Fatalf("first credential = %+v", first)
	}

	// Same (domain, username) overwrites in place: one row, new password.
	second, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "target.test", Username: "hunter@wearehackerone.com", Password: "S3cret-rotated", Source: "agent",
	})
	if err != nil {
		t.Fatalf("second upsert: %v", err)
	}
	if second.ID != first.ID {
		t.Fatalf("same account must keep its row: %d -> %d", first.ID, second.ID)
	}
	list, err := d.TaskCredentials(task.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 1 || list[0].Password != "S3cret-rotated" {
		t.Fatalf("credentials = %+v, want 1 row with the rotated password", list)
	}

	// Agent-recorded credentials require the password that was set.
	if _, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{Domain: "target.test", Username: "x", Source: "agent"}); err == nil {
		t.Fatal("an agent credential with no password must be refused")
	}
	// A user-declared account may omit it (the agent generates and records it later).
	if _, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{Domain: "target.test", Username: "declared", Source: "user"}); err != nil {
		t.Fatalf("user-declared credential with no password must be accepted: %v", err)
	}
	// The password column must never hold the plaintext when a master key is set.
	var stored string
	if err := d.QueryRow(`SELECT password FROM task_credentials WHERE id=$1`, first.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if d.HasMasterKey() && stored == "S3cret-rotated" {
		t.Fatal("password stored in plaintext despite a configured master key")
	}
	if d.HasMasterKey() && !strings.HasPrefix(stored, sealedSecretPrefix) {
		t.Fatalf("sealed password has no prefix: %q", stored)
	}

	if err := d.DeleteTaskCredential(task.ID, first.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := d.DeleteTaskCredential(task.ID, first.ID); err == nil {
		t.Fatal("deleting an absent credential must error")
	}
}
