package db

import (
	"context"
	"errors"
	"testing"
	"time"
)

// mustTask creates a task row to hang tokens off (oob_tokens has a FK).
func mustTask(t *testing.T, d *DB) int64 {
	t.Helper()
	task, err := d.CreateTask("oob callback", "record a callback", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	return task.ID
}

// TestOOBHitIsFiledUnderTheTokenTask: the task id must come from the token, never from
// the callback content, or a crafted token URL could plant evidence in another task.
func TestOOBHitIsFiledUnderTheTokenTask(t *testing.T) {
	d := costDB(t)
	ctx := context.Background()
	taskID := mustTask(t, d)
	otherTask := mustTask(t, d)

	tok, err := d.NewOOBToken(ctx, taskID, "ssrf", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(tok.Token) != 32 {
		t.Fatalf("token = %q, want 32 hex chars", tok.Token)
	}
	hit, err := d.RecordOOBHit(ctx, tok.Token, OOBHit{
		Method: "GET", Host: "x.example", Path: "/probe",
		RemoteAddr: "203.0.113.9:4242", UserAgent: "curl/8", Headers: map[string]string{"X-Powered-By": "Express"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if hit.TaskID != taskID {
		t.Fatalf("hit filed under task %d, want the token's task %d", hit.TaskID, taskID)
	}
	got, err := d.ListOOBHits(ctx, taskID, "", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != hit.ID {
		t.Fatalf("task hits = %+v, want the recorded one", got)
	}
	if got[0].Headers["X-Powered-By"] != "Express" {
		t.Fatalf("headers not preserved: %+v", got[0].Headers)
	}
	// A different task must not see it.
	empty, err := d.ListOOBHits(ctx, otherTask, "", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(empty) != 0 {
		t.Fatalf("another task saw %d hits", len(empty))
	}
	// afterID is what makes "wait for a new hit" cheap.
	none, err := d.ListOOBHits(ctx, taskID, "", hit.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(none) != 0 {
		t.Fatalf("hits after the newest id = %d, want 0", len(none))
	}
}

// TestOOBTokenExpiryAndUnknown: an expired or unknown token cannot be used to record a
// hit, and both answer the same error so the endpoint is not a token oracle.
func TestOOBTokenExpiryAndUnknown(t *testing.T) {
	d := costDB(t)
	ctx := context.Background()
	taskID := mustTask(t, d)

	expired, err := d.NewOOBToken(ctx, taskID, "expired", time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	if _, err := d.ResolveOOBToken(ctx, expired.Token); !errors.Is(err, ErrOOBTokenUnknown) {
		t.Fatalf("expired token resolved, want ErrOOBTokenUnknown, got %v", err)
	}
	if _, err := d.RecordOOBHit(ctx, expired.Token, OOBHit{Method: "GET"}); !errors.Is(err, ErrOOBTokenUnknown) {
		t.Fatalf("hit recorded for expired token, got %v", err)
	}
	if _, err := d.ResolveOOBToken(ctx, "00000000000000000000000000000000"); !errors.Is(err, ErrOOBTokenUnknown) {
		t.Fatalf("unknown token resolved, got %v", err)
	}
}
