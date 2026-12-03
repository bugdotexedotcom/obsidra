package server

import (
	"context"
	"iter"
	"strings"
	"testing"

	"obsidra-sdk/llm"
)

type coldOwnerCaptureProvider struct {
	reqs  []llm.CompletionRequest
	reply string
}

func (p *coldOwnerCaptureProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.reqs = append(p.reqs, req)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(p.reply)}}, "end_turn", llm.Usage{}, nil
}

func (p *coldOwnerCaptureProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestColdOwnerHasZeroToolsAndVetoesDecoy(t *testing.T) {
	prov := &coldOwnerCaptureProvider{
		reply: "```json\n" + `{"verdict":"intended_behavior","confidence":"high","summary":"Response returns a public decoy marker with no negative-control diff.","objections":["No unauthorized cross-account read proven"]}` + "\n```",
	}
	v, err := callColdOwner(context.Background(), prov, "Finding #1: Decoy flag in public page")
	if err != nil {
		t.Fatalf("callColdOwner failed: %v", err)
	}
	if len(prov.reqs) != 1 {
		t.Fatalf("expected 1 LLM call, got %d", len(prov.reqs))
	}
	// Structural role isolation invariant: the cold component owner MUST have zero
	// tools so it can never call update_finding_report or mutate finding state.
	if len(prov.reqs[0].Tools) != 0 {
		t.Fatalf("cold owner received %d tools; cold owner must be strictly read-only with 0 tools", len(prov.reqs[0].Tools))
	}
	veto := formatColdOwnerVeto(*v)
	if !strings.Contains(veto, "cold component-owner veto (intended_behavior") || !strings.Contains(veto, "No unauthorized cross-account read proven") {
		t.Fatalf("expected veto blocking acceptance, got: %q", veto)
	}
}

func TestColdOwnerAcceptAllowsTriageAcceptance(t *testing.T) {
	veto := formatColdOwnerVeto(ColdOwnerVerdict{
		Verdict:    "accept",
		Confidence: "high",
		Summary:    "Bound proof + baseline clearly demonstrate cross-tenant read.",
	})
	if veto != "" {
		t.Fatalf("expected empty veto for accept verdict, got: %q", veto)
	}
}
