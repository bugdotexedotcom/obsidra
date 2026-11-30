package agent

import (
	"context"
	"sync"
	"testing"

	actool "obsidra-sdk/tool"
)

// TestHookSwapUnderConcurrentReads: the host hooks are package globals that the
// server wires and tests swap, while planner/worker loops read them from
// background goroutines. Run under -race this catches an unsynchronized swap;
// on the fixed code every read snapshots under the lock and every write goes
// through a setter, so it is clean.
func TestHookSwapUnderConcurrentReads(t *testing.T) {
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, _, _ = AugmentTools(context.Background(), "worker", nil)
				_ = renderSystem("worker", "default {{.Goal}}", map[string]any{"Goal": "g"})
			}
		}()
	}
	for i := 0; i < 300; i++ {
		SetToolAugment(func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
			return nil, DeferredInfo{}, nil
		})
		SetToolResolve(nil)
		SetPromptOverride(func(string) (string, bool) { return "x {{.Goal}}", true })
	}
	close(stop)
	wg.Wait()
}
