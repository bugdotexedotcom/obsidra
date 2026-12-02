package agent

import (
	"context"
	"iter"
	"strings"
	"testing"

	llm "obsidra-sdk/llm"
	"obsidra/db"
)

// fakeProvider answers Complete() from a scripted list of responses.
type fakeProvider struct {
	responses []llm.Message
	stopped   []string
	usages    []llm.Usage
	calls     int
}

func (f *fakeProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}
func (f *fakeProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	i := f.calls
	f.calls++
	if i >= len(f.responses) {
		i = len(f.responses) - 1
	}
	return f.responses[i], f.stopped[i], f.usages[i], nil
}

// Live regression: the compactor dropped four consecutive rounds with
// "empty body from model" and no diagnostic, so nothing was ever compressed.
// An empty first attempt must be retried with the escalated output budget.
func TestCompressRetriesEmptyResponseWithBiggerBudget(t *testing.T) {
	prov := &fakeProvider{
		responses: []llm.Message{{}, {Content: []llm.ContentBlock{llm.TextBlock("digest body")}}},
		stopped:   []string{"max_tokens", "end_turn"},
		usages:    []llm.Usage{{InputTokens: 900, OutputTokens: 1500, ActualModel: "m"}, {InputTokens: 900, OutputTokens: 40, ActualModel: "m"}},
	}
	c := &Compactor{prov: prov, model: "m"}
	body, err := c.compress(context.Background(), &coldGraph{}, block{}, map[int64]*db.Node{})
	if err != nil {
		t.Fatalf("compress: %v", err)
	}
	if body != "digest body" {
		t.Fatalf("body = %q", body)
	}
	if prov.calls != 2 {
		t.Fatalf("calls = %d, want 2 (empty attempt must be retried)", prov.calls)
	}
}

// When both budgets come back empty the error must name the cause, not just say
// "empty body": stop reason, token usage and served model are what make an
// operator able to act.
func TestCompressEmptyErrorCarriesDiagnostics(t *testing.T) {
	prov := &fakeProvider{
		responses: []llm.Message{{}, {}},
		stopped:   []string{"max_tokens", "max_tokens"},
		usages: []llm.Usage{
			{InputTokens: 8100, OutputTokens: 1500, ActualModel: "deepseek-v4.1-flash"},
			{InputTokens: 8100, OutputTokens: 4000, ActualModel: "deepseek-v4.1-flash"},
		},
	}
	c := &Compactor{prov: prov, model: "m"}
	_, err := c.compress(context.Background(), &coldGraph{}, block{}, map[int64]*db.Node{})
	if err == nil {
		t.Fatal("expected an error when every attempt is empty")
	}
	for _, want := range []string{"stop=", "in=8100", "out=4000", "deepseek-v4.1-flash", "2 output budgets"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q missing %q", err.Error(), want)
		}
	}
}
