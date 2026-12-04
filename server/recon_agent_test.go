package server

import (
	"testing"

	"obsidra/db"
)

func TestShouldAutoDispatchReconWideScopeVsSingleHost(t *testing.T) {
	// Single-host lab -> must NOT auto-dispatch recon_hunter
	if roots, ok := shouldAutoDispatchRecon("Test https://app.example.test for IDOR", "", nil, nil); ok || len(roots) != 0 {
		t.Fatalf("single host should not trigger recon_hunter: ok=%v roots=%v", ok, roots)
	}
	// Wildcard HackerOne scope -> MUST auto-dispatch
	roots, ok := shouldAutoDispatchRecon("Scope: *.plasma.org and *.plasma.to", "Find critical bugs", nil, nil)
	if !ok || len(roots) != 2 {
		t.Fatalf("wildcard scope should trigger recon_hunter: ok=%v roots=%v", ok, roots)
	}
	// Company-linked program scope -> MUST auto-dispatch
	cid := int64(2)
	roots, ok = shouldAutoDispatchRecon("LG UPlus Bug Bounty", "Hunt web services",
		[]db.TaskScope{{Kind: "company", CompanyID: &cid}},
		[]string{"*.lguplus.com", "*.uplus.co.kr"})
	if !ok || len(roots) != 2 {
		t.Fatalf("company scope should trigger recon_hunter: ok=%v roots=%v", ok, roots)
	}
	// Explicit request_deep_recon instruction -> defer to caller, no duplicate auto-dispatch
	if _, ok := shouldAutoDispatchRecon("*.example.com - call request_deep_recon yourself", "", nil, nil); ok {
		t.Fatalf("explicit request_deep_recon description should not auto-dispatch")
	}
}

func TestSeedReconHunterAgentIdempotent(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg}}
	s.seedReconHunterAgent()
	s.seedReconHunterAgent()

	a, err := f.pg.GetAgentByKey(reconHunterAgentKey)
	if err != nil || a == nil || !a.Enabled {
		t.Fatalf("recon_hunter agent not seeded/enabled: a=%+v err=%v", a, err)
	}
	prompt, err := f.pg.CurrentPrompt(a.ID)
	if err != nil || prompt == "" {
		t.Fatalf("recon_hunter prompt missing: err=%v", err)
	}
	for _, forbid := range []string{"report_finding", httpSessionToolName, diffResponsesToolName} {
		for _, bound := range reconHunterTools {
			if bound == forbid {
				t.Fatalf("recon_hunter must be pure recon & ranking only; forbidden tool %q was bound", forbid)
			}
		}
	}
}
