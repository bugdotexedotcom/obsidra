package intercept

import (
	"context"
	"testing"
	"time"
)

// TestEffectiveAskTimeout pins the fail-closed default: a rule that answers
// "ask" without its own window must not block a worker forever. The judge's own
// ask window (300s, deny) is reused so there is one number for this behaviour
// rather than a second magic constant.
func TestEffectiveAskTimeout(t *testing.T) {
	cases := []struct {
		name   string
		dec    Decision
		secs   int
		action string
	}{
		{
			name:   "rule without a window falls back to the judge default",
			dec:    Decision{Action: "ask"},
			secs:   defaultJudgeAskTimeoutSecs,
			action: "deny",
		},
		{
			name:   "rule window is honoured",
			dec:    Decision{Action: "ask", TimeoutEnabled: true, TimeoutSeconds: 5, TimeoutAction: "allow"},
			secs:   5,
			action: "allow",
		},
		{
			name:   "enabled rule with a zero window keeps the legacy 60 second fallback",
			dec:    Decision{Action: "ask", TimeoutEnabled: true, TimeoutSeconds: 0},
			secs:   60,
			action: "deny",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			secs, action := effectiveAskTimeout(tc.dec)
			if secs != tc.secs || action != tc.action {
				t.Fatalf("effectiveAskTimeout(%+v) = (%d, %q), want (%d, %q)", tc.dec, secs, action, tc.secs, tc.action)
			}
		})
	}
}

// TestFatigueGuardDeniesAfterThreshold: the same (agent, tool, input) may be
// asked up to the limit, then every further identical ask is refused without a
// human being woken.
func TestFatigueGuardDeniesAfterThreshold(t *testing.T) {
	g := newFatigueGuard()
	key := "worker-1|Bash|abc123"
	for n := 1; n <= maxAsksPerFatigueWindow; n++ {
		if g.exceeded(key) {
			t.Fatalf("ask %d: exceeded the limit of %d", n, maxAsksPerFatigueWindow)
		}
	}
	if !g.exceeded(key) {
		t.Fatalf("ask %d: expected the fatigue guard to deny", maxAsksPerFatigueWindow+1)
	}
	if !g.exceeded(key) {
		t.Fatalf("ask %d: expected the fatigue guard to keep denying", maxAsksPerFatigueWindow+2)
	}
}

// TestFatigueGuardScopesByKey: a different call, or the same call from another
// agent, must never inherit another key's count.
func TestFatigueGuardScopesByKey(t *testing.T) {
	g := newFatigueGuard()
	for n := 0; n < maxAsksPerFatigueWindow+3; n++ {
		g.exceeded("worker-1|Bash|same-call")
	}
	if g.exceeded("worker-1|Bash|different-call") {
		t.Fatal("a different input must not be throttled by another key's count")
	}
	if g.exceeded("worker-2|Bash|same-call") {
		t.Fatal("a different agent must not be throttled by another key's count")
	}
}

// TestFatigueGuardResetsAfterWindow: entries from an expired window start fresh
// instead of accumulating forever. Backdates the entry instead of sleeping.
func TestFatigueGuardResetsAfterWindow(t *testing.T) {
	g := newFatigueGuard()
	key := "worker-1|Bash|abc123"
	for n := 0; n < maxAsksPerFatigueWindow+2; n++ {
		g.exceeded(key)
	}
	g.mu.Lock()
	g.entries[key].windowEnd = g.entries[key].windowEnd.Add(-2 * askFatigueWindow)
	g.mu.Unlock()
	if g.exceeded(key) {
		t.Fatal("the first ask of a new window must not be denied")
	}
}

// TestHandleAskAutoDeniesRepeatedIdenticalRequests is the behaviour the guard
// exists for: an agent that keeps re-asking for the same denied call (or asks
// while nobody is watching) must not flood the approvals queue or keep a worker
// blocked. The first asks are unblocked by cancelling their context; the ask
// that trips the guard must return at once instead of waiting out its window.
func TestHandleAskAutoDeniesRepeatedIdenticalRequests(t *testing.T) {
	pg := testDB(t)
	i := New(pg)
	dec := Decision{Action: "ask", Message: "test rule asks"}
	input := []byte(`{"command":"cat /etc/passwd"}`)

	base := WithTaskContext(context.Background(), "task-fatigue", "worker-1", nil)
	for n := 0; n < maxAsksPerFatigueWindow; n++ {
		ctx, cancel := context.WithTimeout(base, 50*time.Millisecond)
		i.HandleAsk(ctx, 0, dec, "Bash", input)
		cancel()
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(base, 5*time.Second)
	defer cancel()
	if i.HandleAsk(ctx, 0, dec, "Bash", input) {
		t.Fatal("a fatigue-denied ask must not be approved")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("the %dth identical ask blocked for %v; the guard must deny without waiting", maxAsksPerFatigueWindow+1, elapsed)
	}
}
