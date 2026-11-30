package server

import (
	"testing"
	"time"
)

// TestTriageRecoveryCoversTheColdBacklog: recoverTriage only swept findings aged
// 15m-3h, so the 150 findings older than 3 hours were never retried and stayed
// pending forever (one-shot trigger + no window reaching them). The sweeper needs a
// second, slower lane that covers the cold backlog.
func TestTriageRecoveryCoversTheColdBacklog(t *testing.T) {
	var fresh, stale *triageRecoveryWindow
	for i, w := range triageRecoveryWindows() {
		switch w.Name {
		case "fresh":
			fresh = &triageRecoveryWindows()[i]
		case "stale":
			stale = &triageRecoveryWindows()[i]
		}
	}
	if fresh == nil || stale == nil {
		t.Fatal("triage recovery must have both a fresh and a stale lane")
	}
	if fresh.MinAge != 15*time.Minute || fresh.MaxAge != 3*time.Hour {
		t.Fatalf("fresh lane window = %v..%v", fresh.MinAge, fresh.MaxAge)
	}
	if stale.MinAge != fresh.MaxAge {
		t.Fatalf("stale lane must start where the fresh lane ends: %v vs %v", stale.MinAge, fresh.MaxAge)
	}
	if stale.MaxAge < 7*24*time.Hour {
		t.Fatalf("stale lane max age = %v, want at least a week", stale.MaxAge)
	}
	if stale.Batch > 2 || stale.MaxAttempts > 2 {
		t.Fatalf("cold backlog must be drained slowly: batch=%d attempts=%d", stale.Batch, stale.MaxAttempts)
	}
	if stale.Throttle < 5*time.Minute {
		t.Fatalf("cold backlog throttle = %v, want at least 5m", stale.Throttle)
	}
	if stale.StateKey == "" || stale.StateKey == fresh.StateKey {
		t.Fatalf("lanes must keep separate attempt state: %q vs %q", stale.StateKey, fresh.StateKey)
	}
}
