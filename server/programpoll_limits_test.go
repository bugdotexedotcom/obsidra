package server

import (
	"testing"
	"time"
)

// TestScopeLimitsKeepHackerOneInsideItsRateBudget: HackerOne allows ~600 requests per
// hour. A full baseline has ~1000 programs, so one round must not try to read them all
// (that overran the hourly cap and took over six minutes, during which the panel showed
// the poll as failed).
func TestScopeLimitsKeepHackerOneInsideItsRateBudget(t *testing.T) {
	p := &ProgramPoller{}
	batch, budget := p.scopeLimits("hackerone")
	if batch != hackerOneScopeBatchPerPoll {
		t.Fatalf("hackerone batch = %d, want %d", batch, hackerOneScopeBatchPerPoll)
	}
	if budget != hackerOneRoundScopeBudget {
		t.Fatalf("hackerone budget = %v, want %v", budget, hackerOneRoundScopeBudget)
	}
	// 10-minute cadence: batch * (60/10) + listing pages must stay under 600/hour.
	const cadenceMinutes = 10
	perHour := batch * (60 / cadenceMinutes)
	if perHour+20 > 600 {
		t.Fatalf("%d scope reads/hour plus listing exceeds HackerOne's budget", perHour)
	}
	if budget >= cadenceMinutes*time.Minute {
		t.Fatalf("round budget %v does not fit inside the %dm cadence", budget, cadenceMinutes)
	}
}

// The other platforms keep the shared sizing.
func TestScopeLimitsLeaveOtherPlatformsAlone(t *testing.T) {
	p := &ProgramPoller{}
	if batch, _ := p.scopeLimits("hackenproof"); batch != programScopeBatchPerPoll {
		t.Fatalf("hackenproof batch = %d, want %d", batch, programScopeBatchPerPoll)
	}
}
