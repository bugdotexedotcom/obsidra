package agent

import (
	"strings"
	"testing"
)

// TestPollLoopDetectedOnRepeatedIdenticalPollsWithSleep: three identical read-only
// polls separated by sleeps is a poll loop, not investigation.
func TestPollLoopDetectedOnRepeatedIdenticalPollsWithSleep(t *testing.T) {
	d := newPollLoopDetector()
	poll := `{"command":"curl -s https://target.test/status"}`
	sleep := `{"command":"sleep 5"}`
	out := "status: queued"
	var detected bool
	for i := 0; i < 4 && !detected; i++ {
		d.onToolUse("s"+string(rune('a'+i)), "Bash", sleep)
		d.onToolUse("p"+string(rune('a'+i)), "Bash", poll)
		if d.onToolResult("p"+string(rune('a'+i)), out, false) {
			detected = true
		}
	}
	if !detected {
		t.Fatal("repeated identical read-only polls with sleep must be detected as a poll loop")
	}
}

// TestPollLoopNotDetectedForDistinctPolls: progress (different output or different
// command) is never a poll loop.
func TestPollLoopNotDetectedForDistinctPolls(t *testing.T) {
	d := newPollLoopDetector()
	d.onToolUse("p1", "Bash", `{"command":"curl -s https://target.test/status"}`)
	if d.onToolResult("p1", "queued", false) {
		t.Fatal("a single poll is not a loop")
	}
	d.onToolUse("s1", "Bash", `{"command":"sleep 2"}`)
	d.onToolUse("p2", "Bash", `{"command":"curl -s https://target.test/status"}`)
	if d.onToolResult("p2", "running", false) {
		t.Fatal("different output means progress, not a loop")
	}
	d.onToolUse("p3", "Bash", `{"command":"curl -s https://target.test/other"}`)
	if d.onToolResult("p3", "running", false) {
		t.Fatal("a different command is a different poll")
	}
}

// TestPollLoopResetOnWriteAndOnError: a mutating request or a tool error ends the
// streak, so a write followed by re-polling is legitimate.
func TestPollLoopResetOnWriteAndOnError(t *testing.T) {
	d := newPollLoopDetector()
	for i := 0; i < 2; i++ {
		d.onToolUse("s", "Bash", `{"command":"sleep 1"}`)
		d.onToolUse("p", "Bash", `{"command":"curl -s https://t.test/x"}`)
		d.onToolResult("p", "same", false)
	}
	d.onToolUse("w", "Bash", `{"command":"curl -X POST -d a=1 https://t.test/x"}`)
	d.onToolUse("s2", "Bash", `{"command":"sleep 1"}`)
	d.onToolUse("p2", "Bash", `{"command":"curl -s https://t.test/x"}`)
	if d.onToolResult("p2", "same", false) {
		t.Fatal("a mutating POST between polls must reset the detector")
	}
	if !strings.Contains(ErrPollLoopDetected.Error(), "polling loop") {
		t.Fatal("error message must name the polling loop")
	}
}
