package db

import (
	"context"
	"testing"
)

// The task token total must come from the per-call llm_usage ledger, not from the
// activity graph. Measured live on task 2527: activity kind='result' reported
// 1.57M output tokens while the provider-metered ledger reported 6.35M (4.05x
// undercount), because a result row stores only the run's LAST turn usage.
func TestTokenUsageFromLedgerSumsEveryCall(t *testing.T) {
	d := openScratchDB(t, "_ledger_tokens")
	_ = context.Background()
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("ensure llm_usage: %v", err)
	}
	const taskID = "9901"
	rows := []LLMUsage{
		{TaskID: taskID, Worker: "worker", SessionID: "exp7-worker-i42", InputTokens: 1000, OutputTokens: 100, CacheRead: 800, Status: "ok"},
		{TaskID: taskID, Worker: "worker", SessionID: "exp7-worker-i42", InputTokens: 2000, OutputTokens: 200, CacheRead: 1500, Status: "ok"},
		{TaskID: taskID, Worker: "planner", SessionID: "exp7-planner", InputTokens: 500, OutputTokens: 50, Status: "ok"},
		{TaskID: "other", Worker: "worker", SessionID: "exp8-worker-i1", InputTokens: 9999, OutputTokens: 999, Status: "ok"},
	}
	for i := range rows {
		if err := d.InsertLLMUsage(&rows[i]); err != nil {
			t.Fatalf("insert usage: %v", err)
		}
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id IN ($1,'other')`, taskID) })

	total, err := d.TokenUsageFromLedger(taskID)
	if err != nil {
		t.Fatalf("TokenUsageFromLedger: %v", err)
	}
	if total.InputTokens != 3500 || total.OutputTokens != 350 || total.CacheReadTokens != 2300 {
		t.Fatalf("ledger total = %+v, want in=3500 out=350 cache=2300", total)
	}

	sessions, err := d.SessionTokenUsageFromLedger(taskID)
	if err != nil {
		t.Fatalf("SessionTokenUsageFromLedger: %v", err)
	}
	byKey := map[string]SessionTokenUsage{}
	for _, s := range sessions {
		byKey[s.Session] = s
	}
	if got := byKey["intent:42"]; got.InputTokens != 3000 || got.OutputTokens != 300 {
		t.Fatalf("intent:42 = %+v, want in=3000 out=300 (both calls of the same intent)", got)
	}
	if got := byKey["plan"]; got.InputTokens != 500 || got.OutputTokens != 50 {
		t.Fatalf("plan = %+v, want in=500 out=50", got)
	}
}

func TestSessionKeyForMapsTranscriptIDs(t *testing.T) {
	cases := map[string]string{
		"exp12-worker-i99": "intent:99",
		"exp12-planner":    "plan",
		"exp12-mainagent":  "main:0",
		"exp12-compactor":  "exp12-compactor",
		"":                 "",
	}
	for in, want := range cases {
		if got := sessionKeyFor(in); got != want {
			t.Errorf("sessionKeyFor(%q) = %q, want %q", in, got, want)
		}
	}
}
