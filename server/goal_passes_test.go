package server

import (
	"context"
	"fmt"
	"iter"
	"strings"
	"sync"
	"testing"

	"obsidra-sdk/llm"
)

// fakeGoalProvider scripts the three passes by inspecting the system prompt.
type fakeGoalProvider struct {
	mu       sync.Mutex
	focus    string
	goals    []string // responses to decomposition calls, in order
	verdicts []string // responses to verifier calls, in order
	gcalls   int
	vcalls   int
}

func (f *fakeGoalProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	panic("unused")
}
func (f *fakeGoalProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sys := strings.Join(req.System, " ")
	reply := ""
	switch {
	case strings.Contains(sys, "FOCUS EXTRACTION"):
		reply = f.focus
	case strings.Contains(sys, "goal verifier"):
		if f.vcalls < len(f.verdicts) {
			reply = f.verdicts[f.vcalls]
		}
		f.vcalls++
	default:
		if f.gcalls < len(f.goals) {
			reply = f.goals[f.gcalls]
		}
		f.gcalls++
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(reply)}}, "end_turn", llm.Usage{}, nil
}

func goalJSON(texts ...string) string {
	parts := make([]string, 0, len(texts))
	for _, t := range texts {
		parts = append(parts, fmt.Sprintf(`{"text":%q}`, t))
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// RED: with no classes named in the description, class goals must be rejected and the
// re-ask's area+severity goals accepted.
func TestGoalDerivationDefaultsToAreaGoals(t *testing.T) {
	prov := &fakeGoalProvider{
		focus: `{"classes":[]}`,
		goals: []string{
			goalJSON("Exploit IDOR on dashboard.example to read another tenant's queues"),
			goalJSON("Find critical vulnerabilities in dashboard.example", "Find critical vulnerabilities in api.example"),
		},
		verdicts: []string{
			`{"violations":["goal 0: class IDOR not named in description"],"keep":[]}`,
			`{"violations":[],"keep":[0,1]}`,
		},
	}
	got := deriveGoalsByPasses(context.Background(), prov, "Dashboard and API program for dashboard.example and api.example")
	if len(got) != 2 {
		t.Fatalf("goals=%v", got)
	}
	for _, g := range got {
		if strings.Contains(strings.ToLower(g.Text), "idor") {
			t.Fatalf("class goal survived: %q", g.Text)
		}
	}
}

// Focus classes named by the description are allowed, at area level.
func TestGoalDerivationAllowsNamedFocusClasses(t *testing.T) {
	prov := &fakeGoalProvider{
		focus:    `{"classes":["XSS","SQLi","CSRF"]}`,
		goals:    []string{goalJSON("Find SQL injection vulnerabilities across the program assets")},
		verdicts: []string{`{"violations":[],"keep":[0]}`},
	}
	got := deriveGoalsByPasses(context.Background(), prov, "Requested Focus Areas: XSS, SQLi, CSRF")
	if len(got) != 1 || !strings.Contains(got[0].Text, "SQL") {
		t.Fatalf("goals=%v", got)
	}
}
