package agent

import "testing"

// TestEgressPoolPrefersTaskPool: a task's own pool wins; without one the
// instance-wide pool is used; with neither there is no pool.
func TestEgressPoolPrefersTaskPool(t *testing.T) {
	t.Setenv("OBSIDRA_HTTP_PROXIES", "http://instance:1")
	if got := egressPool([]string{"http://task:2"}); len(got) != 1 || got[0] != "http://task:2" {
		t.Fatalf("task pool = %v", got)
	}
	if got := egressPool(nil); len(got) != 1 || got[0] != "http://instance:1" {
		t.Fatalf("instance pool = %v", got)
	}
	t.Setenv("OBSIDRA_HTTP_PROXIES", "")
	if got := egressPool(nil); got != nil {
		t.Fatalf("empty pools = %v", got)
	}
}
