package agent

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"obsidra/llmpool"
)

func TestSubprobeToolEnforcesConcurrencyTotalBudgetFastPrefAndOutputCap(t *testing.T) {
	started := make(chan struct{}, 4)
	release := make(chan struct{})

	var seenPref llmpool.Preference
	var seenDur time.Duration
	var mu sync.Mutex

	runner := func(ctx context.Context, task string, maxDur time.Duration) (string, error) {
		mu.Lock()
		seenPref = llmpool.PreferenceFrom(ctx)
		seenDur = maxDur
		mu.Unlock()
		if task == "hold" {
			started <- struct{}{}
			<-release
			return "held-done", nil
		}
		if task == "huge" {
			return strings.Repeat("A", 5000), nil
		}
		return "ok:" + task, nil
	}

	tool := NewSubprobeTool(runner)

	// 1. Concurrency cap = 2: launch 2 blocking sub-probes, then 3rd must fail fast.
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = tool.Call(context.Background(), json.RawMessage(`{"task":"hold","minutes":10}`), nil)
		}()
	}
	<-started
	<-started

	res3, err := tool.Call(context.Background(), json.RawMessage(`{"task":"third","minutes":2}`), nil)
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if !res3.IsError || !strings.Contains(strings.ToLower(res3.Flatten()), "concurrent") {
		t.Fatalf("3rd concurrent subprobe = %+v, want concurrency-cap error", res3)
	}
	close(release)
	wg.Wait()

	// Verify fast preference and 4-minute ceiling clamp (requested 10m -> 4m).
	mu.Lock()
	if seenPref != llmpool.PreferenceFast {
		t.Errorf("subprobe preference = %q, want fast", seenPref)
	}
	if seenDur != 4*time.Minute {
		t.Errorf("subprobe duration = %v, want clamped 4m", seenDur)
	}
	mu.Unlock()

	// 2. Output cap: 5000-byte result must be bounded to <= 2600 chars.
	hugeRes, err := tool.Call(context.Background(), json.RawMessage(`{"task":"huge","minutes":2}`), nil)
	if err != nil || hugeRes.IsError {
		t.Fatalf("huge subprobe failed: %v %+v", err, hugeRes)
	}
	if len(hugeRes.Flatten()) > 2650 {
		t.Fatalf("subprobe output not bounded: len=%d", len(hugeRes.Flatten()))
	}

	// 3. Total cap = 6 (already used 2 hold + 1 huge = 3; next 3 succeed, 7th rejected).
	for i := 0; i < 3; i++ {
		r, _ := tool.Call(context.Background(), json.RawMessage(`{"task":"quick","minutes":1}`), nil)
		if r.IsError {
			t.Fatalf("subprobe #%d unexpectedly failed: %s", i+4, r.Flatten())
		}
	}
	res7, _ := tool.Call(context.Background(), json.RawMessage(`{"task":"seventh","minutes":1}`), nil)
	if !res7.IsError || !strings.Contains(strings.ToLower(res7.Flatten()), "limit") {
		t.Fatalf("7th subprobe = %+v, want total-limit error", res7)
	}
}
