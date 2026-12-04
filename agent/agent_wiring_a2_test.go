package agent

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"testing"

	"obsidra-sdk/llm"
	actool "obsidra-sdk/tool"
	"obsidra/db"
)

func toolNamesSet(tools []actool.CoreTool) map[string]bool {
	m := make(map[string]bool, len(tools))
	for _, tool := range tools {
		if tool != nil {
			m[tool.Name()] = true
		}
	}
	return m
}

// 5a. coverage_ledger.go:42 must nil-check t.ts.DB() before calling Assets().
func TestRecordCoverageSurvivesNilExplorationDB(t *testing.T) {
	ts := NewToolSet(&db.ExplorationStore{}, "worker")
	ts.SetTaskID(42)
	// t.as is nil and t.ts.DB() is nil — must return a tool error, not panic.
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("record_coverage panicked on nil t.ts.DB(): %v", r)
		}
	}()
	res, err := ts.recordCoverage().Call(context.Background(), json.RawMessage(`{"surface":"https://a.test/x","risk_area":"idor","outcome":"no_issue_found","evidence":"e"}`), nil)
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "requires a task context") {
		t.Fatalf("got IsError=%v %q, want task context error", res.IsError, res.Flatten())
	}
}

// 5b. capability.go:132 must attribute planner-authored capabilities to "planner"
// even when t.ownerNode > 0 (Planner.Plan sets ownerNode to the task origin fact).
func TestCapabilityAuthorAttributesPlannerCorrectly(t *testing.T) {
	if got := capabilityAuthor("planner", 99); got != "planner" {
		t.Fatalf("capabilityAuthor(planner, 99) = %q, want planner", got)
	}
	if got := capabilityAuthor("work#1", 99); got != "worker" {
		t.Fatalf("capabilityAuthor(work#1, 99) = %q, want worker", got)
	}
	if got := capabilityAuthor("work#1", 0); got != "planner" {
		t.Fatalf("capabilityAuthor(work#1, 0) = %q, want planner", got)
	}
}

// 5c. worker.go: Worker notify callbacks (SetNotify / SetNotifyHint / WithWorkerNotify)
// must wire into ToolSet so propose_hypothesis and record_capability wake the planner.
func TestWorkerNotifyCallbacksWireIntoToolSet(t *testing.T) {
	w := NewWorker(nil, "m", t.TempDir(), nil, 0, 1)
	var notified int
	var hints []string
	w.SetNotify(func() { notified++ })
	w.SetNotifyHint(func(h []string) { hints = append(hints, h...) })

	tsx := NewToolSet(nil, "work#1")
	w.wireNotifyCallbacks(context.Background(), tsx)
	if tsx.notify == nil || tsx.notifyHint == nil {
		t.Fatalf("expected notify and notifyHint wired on ToolSet, got notify=%v notifyHint=%v", tsx.notify != nil, tsx.notifyHint != nil)
	}
	tsx.notify()
	tsx.notifyHint([]string{"[hypothesis #1 idor] test"})
	if notified != 1 || len(hints) != 1 || hints[0] != "[hypothesis #1 idor] test" {
		t.Fatalf("callbacks not invoked: notified=%d hints=%v", notified, hints)
	}

	// Context-carried callbacks override worker defaults so a shared Worker
	// across tasks never leaks notifications across tasks.
	var ctxNotified int
	var ctxHints []string
	ctx := WithWorkerNotify(context.Background(), func() { ctxNotified++ }, func(h []string) { ctxHints = append(ctxHints, h...) })
	tsx2 := NewToolSet(nil, "work#2")
	w.wireNotifyCallbacks(ctx, tsx2)
	tsx2.notify()
	tsx2.notifyHint([]string{"ctx-hint"})
	if ctxNotified != 1 || len(ctxHints) != 1 || ctxHints[0] != "ctx-hint" {
		t.Fatalf("ctx callbacks not used: ctxNotified=%d ctxHints=%v", ctxNotified, ctxHints)
	}
}

// 5d. tools_insert.go: MainAgentTools includes obsidra_test_account and gates
// analyze_image on visionAnalyze != nil; WorkerTools also gates analyze_image.
func TestMainAgentAndWorkerToolVisionAndAccountGating(t *testing.T) {
	tsNoVision := NewToolSet(nil, "human")
	mainNoVision := toolNamesSet(tsNoVision.MainAgentTools())
	if !mainNoVision["obsidra_test_account"] {
		t.Fatal("MainAgentTools() must include obsidra_test_account")
	}
	if mainNoVision["analyze_image"] {
		t.Fatal("MainAgentTools() must omit analyze_image when visionAnalyze is nil")
	}
	workerNoVision := toolNamesSet(tsNoVision.WorkerTools())
	if workerNoVision["analyze_image"] {
		t.Fatal("WorkerTools() must omit analyze_image when visionAnalyze is nil")
	}

	tsWithVision := NewToolSet(nil, "human")
	tsWithVision.SetVisionAnalyzer(func(context.Context, string, string) (string, error) { return "ok", nil })
	mainWithVision := toolNamesSet(tsWithVision.MainAgentTools())
	if !mainWithVision["obsidra_test_account"] || !mainWithVision["analyze_image"] {
		t.Fatalf("MainAgentTools() with vision missing expected tools: account=%v analyze_image=%v",
			mainWithVision["obsidra_test_account"], mainWithVision["analyze_image"])
	}
	workerWithVision := toolNamesSet(tsWithVision.WorkerTools())
	if !workerWithVision["analyze_image"] {
		t.Fatal("WorkerTools() must include analyze_image when visionAnalyze is wired")
	}

	// BuiltinToolSeeds must still seed analyze_image (for mainagent+worker) and
	// obsidra_test_account without duplicate agent entries.
	seeds := BuiltinToolSeeds()
	byKey := map[string]ToolSeed{}
	for _, s := range seeds {
		byKey[s.Key] = s
	}
	if _, ok := byKey["analyze_image"]; !ok {
		t.Fatal("BuiltinToolSeeds() must still seed analyze_image")
	}
	acctSeed, ok := byKey["obsidra_test_account"]
	if !ok {
		t.Fatal("BuiltinToolSeeds() missing obsidra_test_account")
	}
	seenAgents := map[string]int{}
	for _, a := range acctSeed.Agents {
		seenAgents[a]++
		if seenAgents[a] > 1 {
			t.Fatalf("obsidra_test_account seed has duplicate agent %q: %v", a, acctSeed.Agents)
		}
	}
}

type captureReqProvider struct {
	seenTools []string
}

func (p *captureReqProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	for _, td := range req.Tools {
		p.seenTools = append(p.seenTools, td.Name)
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func (p *captureReqProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	for _, td := range req.Tools {
		p.seenTools = append(p.seenTools, td.Name)
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("ok")}}, "end_turn", llm.Usage{}, nil
}

// 5e. goals.go: DecomposeGoalsWithProvider must call AugmentTools(ctx, "goals", ...).
func TestDecomposeGoalsWiresAugmentTools(t *testing.T) {
	oldAug := CurrentToolAugment()
	oldRes := CurrentToolResolve()
	t.Cleanup(func() {
		SetToolAugment(oldAug)
		SetToolResolve(oldRes)
	})

	var augKey, resKey string
	extraTool := readTool("goals_custom_probe", "extra goals tool", obj(nil), func(context.Context, json.RawMessage) (actool.Result, error) {
		return actool.Text("ok"), nil
	})
	SetToolAugment(func(_ context.Context, key string) ([]actool.CoreTool, DeferredInfo, func()) {
		augKey = key
		return []actool.CoreTool{extraTool}, DeferredInfo{}, nil
	})
	SetToolResolve(func(_ context.Context, key string, tools []actool.CoreTool) []actool.CoreTool {
		resKey = key
		return tools
	})

	prov := &captureReqProvider{}
	DecomposeGoalsWithProvider(context.Background(), prov, t.TempDir(), "Test app.example.com", "", nil, nil, 0, false, false, 0, nil)
	if augKey != "goals" {
		t.Fatalf("ToolAugment agentKey = %q, want %q", augKey, "goals")
	}
	if resKey != "goals" {
		t.Fatalf("ToolResolve agentKey = %q, want %q", resKey, "goals")
	}
	found := false
	for _, name := range prov.seenTools {
		if name == "goals_custom_probe" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("augmented tool not forwarded to provider; seenTools=%v", prov.seenTools)
	}
}

// 5f. tools_gateway.go: probe_gateway must fall back to SurfaceFetch when SurfaceFetchHeaders is nil.
func TestProbeGatewayFallsBackToSurfaceFetchWhenHeadersFetcherNil(t *testing.T) {
	prevFetch := SurfaceFetch
	prevHeaders := SurfaceFetchHeaders
	t.Cleanup(func() {
		SurfaceFetch = prevFetch
		SurfaceFetchHeaders = prevHeaders
	})

	var fetchedURL string
	SurfaceFetch = func(_ context.Context, rawURL string) (int, string, []byte, error) {
		fetchedURL = rawURL
		return 401, "application/json", []byte(`{"error":"unauthorized"}`), nil
	}
	SurfaceFetchHeaders = nil

	// 1. Direct fallback helper invokes SurfaceFetch when SurfaceFetchHeaders == nil.
	status, body, respHeaders, err := fetchGatewayProbe(context.Background(), "https://gw.example.com/mfa", map[string]string{"X-Test": "1"})
	if err != nil {
		t.Fatalf("fetchGatewayProbe failed: %v", err)
	}
	if fetchedURL != "https://gw.example.com/mfa" || status != 401 || !strings.Contains(string(body), "unauthorized") || respHeaders != nil {
		t.Fatalf("unexpected fallback result: url=%q status=%d body=%q headers=%v", fetchedURL, status, string(body), respHeaders)
	}

	// 2. probe_gateway handler must not reject with "no egress fetcher" when SurfaceFetch != nil.
	ts := NewToolSet(nil, "worker")
	res, err := ts.probeGateway().Call(context.Background(), json.RawMessage(`{"host":"gw.example.com","paths":["/mfa"]}`), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(res.Flatten(), "no egress fetcher") {
		t.Fatalf("probe_gateway wrongly rejected nil SurfaceFetchHeaders when SurfaceFetch is configured: %q", res.Flatten())
	}
}
