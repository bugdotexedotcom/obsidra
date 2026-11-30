package server

import (
	"context"
	"errors"
	"iter"
	"testing"
	"time"

	"obsidra-sdk/llm"
	"obsidra/intercept"
)

// flakyReviewProvider fails the first `failures` Stream calls, then returns a
// valid verdict. It counts Stream invocations so a test can prove a retry
// actually happened.
type flakyReviewProvider struct {
	failures int
	calls    int
}

const reviewVerdictAllow = `{"decision":"allow","comment":"Actual action: read a file; Consequence on success: no change; Matched rule: none"}`

func (p *flakyReviewProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.calls++
	fail := p.calls <= p.failures
	return func(yield func(llm.StreamEvent, error) bool) {
		if fail {
			yield(llm.StreamEvent{}, errors.New("transport: connection reset by peer"))
			return
		}
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: reviewVerdictAllow}, nil)
	}
}

func (p *flakyReviewProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// noRetryDelay keeps the retry tests fast and the limiter tests isolated.
func noRetryDelay(t *testing.T) {
	t.Helper()
	oldBackoff, oldInterval := judgeRetryBackoff, judgeMinInterval
	judgeRetryBackoff = []time.Duration{0, 0}
	judgeMinInterval = 0
	judgeLimiterMu.Lock()
	judgeLastCall = time.Time{}
	judgeLimiterMu.Unlock()
	t.Cleanup(func() {
		judgeRetryBackoff, judgeMinInterval = oldBackoff, oldInterval
		judgeLimiterMu.Lock()
		judgeLastCall = time.Time{}
		judgeLimiterMu.Unlock()
	})
}

// TestJudgeRetriesTransientModelFailures: one transport failure must not fall
// through to the failure policy while a retry can still produce a verdict.
func TestJudgeRetriesTransientModelFailures(t *testing.T) {
	noRetryDelay(t)
	p := &flakyReviewProvider{failures: 1}
	text, err := reviewCompletionWithRetry(t.Context(), p, "prompt", intercept.ReviewInput{})
	if err != nil {
		t.Fatalf("reviewCompletionWithRetry: %v", err)
	}
	if p.calls != 2 {
		t.Fatalf("Stream calls = %d, want 2 (one failure, one success)", p.calls)
	}
	if got := intercept.ParseVerdict(text).Action; got != "allow" {
		t.Fatalf("verdict = %q, want allow from the retried response", got)
	}
}

// TestJudgeStopsAfterBoundedRetries: a provider that never recovers must not be
// retried forever; the caller applies the failure policy after the budget.
func TestJudgeStopsAfterBoundedRetries(t *testing.T) {
	noRetryDelay(t)
	p := &flakyReviewProvider{failures: 100}
	if _, err := reviewCompletionWithRetry(t.Context(), p, "prompt", intercept.ReviewInput{}); err == nil {
		t.Fatal("a permanently failing provider returned no error")
	}
	if want := 1 + len(judgeRetryBackoff); p.calls != want {
		t.Fatalf("Stream calls = %d, want %d", p.calls, want)
	}
}

// TestJudgeRetryStopsOnCanceledContext: a cancelled judge call must not keep
// retrying after the caller gave up.
func TestJudgeRetryStopsOnCanceledContext(t *testing.T) {
	noRetryDelay(t)
	p := &flakyReviewProvider{failures: 100}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := reviewCompletionWithRetry(ctx, p, "prompt", intercept.ReviewInput{}); err == nil {
		t.Fatal("a cancelled judge call returned no error")
	}
	if p.calls > 1 {
		t.Fatalf("Stream calls = %d after cancellation, want at most 1", p.calls)
	}
}

// TestJudgeRateLimitSpacesRequests: a burst of unmatched tool calls must not
// hammer the judge profile; the process keeps one call per interval.
func TestJudgeRateLimitSpacesRequests(t *testing.T) {
	noRetryDelay(t)
	judgeMinInterval = 25 * time.Millisecond
	judgeLimiterMu.Lock()
	judgeLastCall = time.Now()
	judgeLimiterMu.Unlock()
	start := time.Now()
	if err := waitJudgeInterval(t.Context()); err != nil {
		t.Fatalf("waitJudgeInterval: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 15*time.Millisecond {
		t.Fatalf("second judge call waited %v, want about 25ms", elapsed)
	}
}
