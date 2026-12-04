package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obsidra-sdk/llm"
	actool "obsidra-sdk/tool"
	"obsidra/db"
)

func TestPlannerEndgameRoundGetsBoundedBudgetNotOneSecondClamp(t *testing.T) {
	// Simulate a task whose absolute deadline already elapsed 5 minutes ago and
	// entered the Final endgame planner round. With the old 1s clamp, a 1.1s
	// first turn that emits a tool call triggers ReasonTimeout before turn 2
	// can complete.
	wantText := "Endgame judgement complete."
	turns := 0
	oldAug := CurrentToolAugment()
	oldRes := CurrentToolResolve()
	t.Cleanup(func() {
		SetToolAugment(oldAug)
		SetToolResolve(oldRes)
	})
	SetToolResolve(nil)
	noop := readTool("endgame_check", "noop check", obj(nil), func(context.Context, json.RawMessage) (actool.Result, error) {
		return actool.Text("ok"), nil
	})
	SetToolAugment(func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
		return []actool.CoreTool{noop}, DeferredInfo{}, nil
	})

	provider := captureUsageProvider{stream: func(ctx context.Context, yield func(llm.StreamEvent, error) bool) {
		turns++
		if turns == 1 {
			select {
			case <-time.After(1150 * time.Millisecond):
			case <-ctx.Done():
				yield(llm.StreamEvent{}, ctx.Err())
				return
			}
			yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "tu-end", ToolName: "endgame_check"}, nil)
			yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{}`}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
			return
		}
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: wantText}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}}

	ctx := WithTaskClock(context.Background(), TaskClock{
		DeadlineUnix: time.Now().Add(-5 * time.Minute).Unix(),
		Final:        true,
	})
	p := NewPlanner(provider, "test-model", t.TempDir(), nil, 0, 4)
	var toolRan bool
	_, reason, err := p.Plan(ctx, 42, nil, nil, "Prove goal on target", nil, func(a db.Activity) {
		if a.Kind == "tool_result" && a.Tool == "endgame_check" && !a.IsError {
			toolRan = true
		}
	})
	if err != nil {
		t.Fatalf("endgame Plan failed: %v", err)
	}
	if !toolRan {
		t.Fatalf("endgame tool call was cut off prematurely (1s MaxDuration clamp bug); turns=%d reason=%q", turns, reason)
	}
	if reason != wantText {
		t.Fatalf("reason = %q, want %q", reason, wantText)
	}
}

func TestPlannerSpillsOversizedToolOutputToTaskDir(t *testing.T) {
	oldAug := CurrentToolAugment()
	oldRes := CurrentToolResolve()
	t.Cleanup(func() {
		SetToolAugment(oldAug)
		SetToolResolve(oldRes)
	})
	SetToolResolve(nil)

	bigBody := strings.Repeat("LINE_OF_TOOL_OUTPUT_0123456789\n", 600) // ~18.6KB > 12KB
	bigTool := readTool("big_planner_probe", "returns oversized output", obj(nil), func(context.Context, json.RawMessage) (actool.Result, error) {
		return actool.Text(bigBody), nil
	})
	SetToolAugment(func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
		return []actool.CoreTool{bigTool}, DeferredInfo{}, nil
	})

	workDir := t.TempDir()
	turn := 0
	var seenToolResult string
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		turn++
		if turn == 1 {
			yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "tu-big", ToolName: "big_planner_probe"}, nil)
			yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{}`}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
			return
		}
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}}

	p := NewPlanner(provider, "test-model", workDir, nil, 0, 4)
	_, _, err := p.Plan(context.Background(), 77, nil, nil, "Test spill", nil, func(a db.Activity) {
		if a.Kind == "tool_result" && a.Tool == "big_planner_probe" {
			seenToolResult = a.Detail
		}
	})
	if err != nil {
		t.Fatalf("Plan failed: %v", err)
	}
	if !strings.Contains(seenToolResult, "saved byte-exact to ") {
		t.Fatalf("oversized planner tool output was not spilled to disk: %q", seenToolResult)
	}
	taskDir := filepath.Join(workDir, "tasks", "77")
	if !strings.Contains(seenToolResult, taskDir) {
		t.Fatalf("spilled path not under taskDir %q: %q", taskDir, seenToolResult)
	}
	// Verify the spilled file actually exists on disk with exact content.
	var found bool
	_ = filepath.WalkDir(taskDir, func(path string, d os.DirEntry, werr error) error {
		if werr == nil && !d.IsDir() && strings.HasPrefix(d.Name(), "big_planner_probe-") {
			data, rerr := os.ReadFile(path)
			if rerr == nil && string(data) == bigBody {
				found = true
			}
		}
		return nil
	})
	if !found {
		t.Fatalf("expected spilled byte-exact file under %s, none found", taskDir)
	}
}

func TestPlannerAndNodeDetailDoNotMentionAssetNeighbors(t *testing.T) {
	if strings.Contains(plannerDefaultTmpl, "asset_neighbors") {
		t.Fatal("plannerDefaultTmpl must not reference nonexistent tool asset_neighbors")
	}
	ts := NewToolSet(nil, "planner")
	nd := ts.nodeDetail()
	if strings.Contains(nd.Description(), "asset_neighbors") {
		t.Fatalf("node_detail description references nonexistent asset_neighbors: %q", nd.Description())
	}
}
