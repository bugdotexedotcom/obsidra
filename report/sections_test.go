package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// A bounty report is judged on impact and remediation. When the recorder captured them the
// deliverable must render them in the right order, including for a finding with no captured
// traffic (which is the common case for a logic bug proved by reasoning).
func TestMarkdownRendersDeliverableSections(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"vulnclass":   "IDOR",
		"name":        "Order of another tenant readable",
		"severity":    "high",
		"summary":     "Tenant A can read tenant B orders.",
		"description": "The order endpoint trusts the id parameter without an ownership check.",
		"impact":      "Any authenticated user can read any other tenant's orders, 40k records.",
		"remediation": "Scope the query by the authenticated tenant and reject foreign ids.",
		"evidence":    map[string]any{"by": "worker", "poc": "GET /orders/1234 as tenant A returns tenant B data"},
	})
	in := Input{
		Title:       "Acme engagement",
		Goal:        "Find access control bugs",
		GeneratedAt: time.Unix(0, 0),
		Findings:    []*db.Node{{ID: 1, Kind: db.KindFinding, Payload: payload}},
	}
	out := Markdown(in)
	for _, want := range []string{
		"**Description:**", "trusts the id parameter",
		"**Impact:**", "40k records",
		"**Remediation:**", "Scope the query by the authenticated tenant",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report is missing %q\n%s", want, out)
		}
	}
	// Order matters for a reader: description, impact, proof, remediation.
	di := strings.Index(out, "**Description:**")
	ii := strings.Index(out, "**Impact:**")
	pi := strings.Index(out, "**PoC / Evidence:**")
	ri := strings.Index(out, "**Remediation:**")
	if !(di < ii && ii < pi && pi < ri) {
		t.Errorf("section order wrong: description=%d impact=%d poc=%d remediation=%d", di, ii, pi, ri)
	}
}

// Gate warnings nudge the operator, they never block a deliverable: a report that predates
// the sections is still submittable, it just tells you a triager will ask for impact.
func TestGateWarnsWhenSectionsAreMissing(t *testing.T) {
	doc := "# Report\n\n## Summary\n\n- Confirmed findings: **1**\n- Assets: subdomain 1\n\n## Findings\n\n### 1. [HIGH] IDOR\n\nTenant A reads tenant B orders.\n\n_No captured traffic is bound to this finding; the PoC above is model-authored and has not been replayable from traffic._\n"
	res := Gate(doc)
	if !res.OK() {
		t.Fatalf("a structurally sound report must pass: %v", res.Errors)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "no impact section") {
		t.Errorf("warnings should flag the missing impact section, got %v", res.Warnings)
	}
	if !strings.Contains(joined, "no remediation section") {
		t.Errorf("warnings should flag the missing remediation section, got %v", res.Warnings)
	}
}

// A report that carries the sections gets no such warning.
func TestGateAcceptsReportWithSections(t *testing.T) {
	doc := "# Report\n\n## Summary\n\n- Confirmed findings: **1**\n- Assets: subdomain 1\n\n## Findings\n\n### 1. [HIGH] IDOR\n\nSummary.\n\n**Description:**\n\nroot cause\n\n**Impact:**\n\nimpact\n\n**Remediation:**\n\nfix\n\n_No captured traffic is bound to this finding; the PoC above is model-authored and has not been replayable from traffic._\n"
	res := Gate(doc)
	if !res.OK() {
		t.Fatalf("errors: %v", res.Errors)
	}
	joined := strings.Join(res.Warnings, "\n")
	if strings.Contains(joined, "no impact section") || strings.Contains(joined, "no remediation section") {
		t.Errorf("sections present but still warned: %v", res.Warnings)
	}
}

func TestMarkdownRendersStandaloneTriageReportAndPassesGate(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"vulnclass":   "IDOR",
		"name":        "Cross-tenant invoice read",
		"severity":    "high",
		"summary":     "User A reads User B invoice.",
		"description": "Missing tenant filter.",
		"impact":      "Full invoice PII disclosure.",
		"remediation": "Check tenant_id on query.",
	})
	node := &db.Node{ID: 42, Kind: db.KindFinding, Payload: payload}
	in := Input{
		Title:       "Acme Engagement",
		Goal:        "Audit billing API",
		GeneratedAt: time.Unix(0, 0),
		Findings:    []*db.Node{node},
		StandaloneReport: func(n *db.Node) string {
			if n.ID == 42 {
				return "# Triage Narrative\n## Root Cause\nVerified cross-tenant read on `/api/v2/invoices/99`.\n### Reproduction\n1. Send GET with User A token."
			}
			return ""
		},
	}
	out := Markdown(in)
	for _, want := range []string{
		"Verified cross-tenant read on `/api/v2/invoices/99`.",
		"1. Send GET with User A token.",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered markdown missing standalone triage report content %q:\n%s", want, out)
		}
	}
	if res := Gate(out); !res.OK() {
		t.Fatalf("Gate rejected report containing standalone triage report headings: %v\n%s", res.Errors, out)
	}
}
