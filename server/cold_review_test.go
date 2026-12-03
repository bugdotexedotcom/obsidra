package server

import (
	"context"
	"iter"
	"testing"

	"obsidra-sdk/llm"
)

type coldReaderCaptureProvider struct {
	reqs  []llm.CompletionRequest
	reply string
}

func (p *coldReaderCaptureProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.reqs = append(p.reqs, req)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(p.reply)}}, "end_turn", llm.Usage{}, nil
}

func (p *coldReaderCaptureProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestColdReaderHasZeroToolsAndRejectsDecoy(t *testing.T) {
	prov := &coldReaderCaptureProvider{
		reply: `{"verdict":"intended_behavior","confidence":"high","summary":"Response returns a public decoy marker with no negative-control diff.","objections":["No unauthorized cross-account read proven"]}`,
	}
	v, err := callColdReader(context.Background(), prov, coldComponentOwnerSystemPrompt, "Finding #1: Decoy flag in public page")
	if err != nil {
		t.Fatalf("callColdReader failed: %v", err)
	}
	if len(prov.reqs) != 1 {
		t.Fatalf("expected 1 LLM call, got %d", len(prov.reqs))
	}
	// Structural role isolation invariant: cold readers MUST have zero tools so they
	// can never call update_finding_report or mutate finding state.
	if len(prov.reqs[0].Tools) != 0 {
		t.Fatalf("cold reader received %d tools; cold readers must be strictly read-only with 0 tools", len(prov.reqs[0].Tools))
	}
	if v.Verdict != "intended_behavior" || v.Confidence != "high" {
		t.Fatalf("unexpected cold owner verdict: %+v", v)
	}
}

func TestColdTriagerParsesSelfDuplicateVerdict(t *testing.T) {
	raw := "```json\n{\"verdict\":\"duplicate\",\"confidence\":\"high\",\"duplicate_of\":142,\"severity_ok\":false,\"summary\":\"Same root cause as #142\",\"issues\":[\"duplicate of #142\"]}\n```"
	v, err := parseColdReviewJSON(raw)
	if err != nil {
		t.Fatalf("parseColdReviewJSON failed: %v", err)
	}
	if v.Verdict != "duplicate" || v.DuplicateOf == nil || *v.DuplicateOf != 142 {
		t.Fatalf("expected duplicate_of=142, got %+v", v)
	}
}
