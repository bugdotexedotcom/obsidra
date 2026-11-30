package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"obsidra-sdk/llm"
	"obsidra-sdk/permission"
	"obsidra-sdk/tool"
)

// TestRepeatedFailureGuidanceDoesNotAbortOrRepeatEffects: the third and sixth
// identical failed call produce a correction notice, but the run is never
// interrupted and no tool call is replayed.
func TestRepeatedFailureGuidanceDoesNotAbortOrRepeatEffects(t *testing.T) {
	for _, success := range []bool{false, true} {
		t.Run(fmt.Sprint(success), func(t *testing.T) {
			calls := 0
			probe := tool.Build(tool.Spec{Name: "probe", Schema: map[string]any{"type": "object"}, Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
				calls++
				if success {
					return tool.Text("still running"), nil
				}
				return tool.Errorf("missing_input: synthetic input unavailable. Read the current state."), nil
			}})
			m := &scriptedModel{}
			for i := 0; i < 7; i++ {
				input := `{"x":1,"y":2}`
				if i%2 == 1 {
					input = `{ "y": 2, "x": 1 }` // same arguments, different serialization
				}
				m.turns = append(m.turns, toolTurn(fmt.Sprint(i), "probe", input))
			}
			m.turns = append(m.turns, textTurn("done"))
			reg := tool.NewRegistry(probe, tool.Build(tool.Spec{Name: "ask_main_agent"}))
			term := drain(t, QueryInput{Tools: reg, PermissionMode: permission.ModeBypass}, QueryDeps{CallModel: m.call})
			if term.Reason != ReasonCompleted || calls != 7 {
				t.Fatalf("unexpected interruption or replay: reason=%v calls=%d", term.Reason, calls)
			}
			notices, escalate := 0, false
			for _, msg := range term.Messages {
				if strings.Contains(msg.Text(), "[repeated-tool-failure]") {
					notices++
					escalate = escalate || strings.Contains(msg.Text(), "one ask_main_agent")
				}
			}
			want := 2
			if success {
				want = 0
			}
			if notices != want || (!success && !escalate) {
				t.Fatalf("notices=%d want=%d escalate=%v", notices, want, escalate)
			}
		})
	}
}

// TestRepeatedFailureResetsOnChangedArgumentsOrSuccess: a different argument or a
// successful call is a new attempt, not a repeated failure.
func TestRepeatedFailureResetsOnChangedArgumentsOrSuccess(t *testing.T) {
	l := &loop{ctx: context.Background(), in: QueryInput{Tools: tool.NewRegistry()}}
	use := llm.ContentBlock{ID: "one", Name: "probe", Input: json.RawMessage(`{"id":1}`)}
	fail := llm.ToolResultText("one", "missing", true)
	l.noteRepeatedFailures([]llm.ContentBlock{use}, []llm.ContentBlock{fail})
	l.noteRepeatedFailures([]llm.ContentBlock{use}, []llm.ContentBlock{fail})
	use.Input = json.RawMessage(`{"id":2}`)
	l.noteRepeatedFailures([]llm.ContentBlock{use}, []llm.ContentBlock{fail})
	l.noteRepeatedFailures([]llm.ContentBlock{use}, []llm.ContentBlock{llm.ToolResultText("one", "ok", false)})
	l.noteRepeatedFailures([]llm.ContentBlock{use}, []llm.ContentBlock{fail})
	if len(l.messages) != 0 {
		t.Fatalf("changed attempt counted as a repeated failure: %d messages", len(l.messages))
	}
}
