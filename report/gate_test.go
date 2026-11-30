package report

import (
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

func renderedReport(t *testing.T, evidence func(*db.Node) []CapturedExchange) string {
	t.Helper()
	return Markdown(Input{
		Title:       "Example engagement",
		Goal:        "prove the bug",
		GeneratedAt: time.Unix(0, 0),
		Findings:    []*db.Node{findingNode(t, idorPayload)},
		Evidence:    evidence,
	})
}

func hasProblem(res GateResult, substr string) bool {
	for _, e := range append(append([]string{}, res.Errors...), res.Warnings...) {
		if strings.Contains(e, substr) {
			return true
		}
	}
	return false
}

// TestGateAcceptsRenderedReportWithPackets: the document the renderer produces
// from bound traffic is deliverable.
func TestGateAcceptsRenderedReportWithPackets(t *testing.T) {
	md := renderedReport(t, func(*db.Node) []CapturedExchange {
		return []CapturedExchange{{
			Role: "proof", Method: "GET", URL: "https://app.example.test/api/v1/users/2", Status: 200,
			ReqHead:  "GET /api/v1/users/2 HTTP/1.1\r\nHost: app.example.test\r\n",
			RespHead: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
			RespBody: []byte(`{"owner":"user-one"}`),
		}}
	})
	if res := Gate(md); !res.OK() {
		t.Fatalf("gate rejected a deliverable report: %+v", res)
	}
}

// TestGateWarnsOnModelAuthoredProof: a report can exist without captured
// traffic, but it must not pass silently as if it had replayable proof.
func TestGateWarnsOnModelAuthoredProof(t *testing.T) {
	res := Gate(renderedReport(t, nil))
	if !res.OK() {
		t.Fatalf("model-authored report should be deliverable with a warning: %+v", res)
	}
	if !hasProblem(res, "model-authored") {
		t.Fatalf("gate did not warn about model-authored proof: %+v", res)
	}
}

// TestGateRejectsMissingSections covers documents that are not reports.
func TestGateRejectsMissingSections(t *testing.T) {
	res := Gate("# Just a title\n\nnothing else\n")
	if res.OK() {
		t.Fatal("gate accepted a document without Summary or Findings")
	}
	if !hasProblem(res, "Summary") || !hasProblem(res, "Findings") {
		t.Fatalf("gate errors do not name the missing sections: %+v", res)
	}
}

// TestGateRejectsMalformedPacket: a packet block that is not a request or a
// status line would be pasted blindly into a triage ticket, so it is an error.
func TestGateRejectsMalformedPacket(t *testing.T) {
	md := "## Summary\n\n- x\n\n## Findings\n\n### 1. [HIGH] Example\n\nsummary\n\n```http\nthis is not a request line\nHost: app.example.test\n```\n"
	res := Gate(md)
	if res.OK() {
		t.Fatalf("gate accepted a packet without a request line: %+v", res)
	}
	if !hasProblem(res, "packet does not start") {
		t.Fatalf("gate error is not about the packet: %+v", res)
	}
}

// TestGateRejectsUnclosedFence: a truncated document must not pass as complete.
func TestGateRejectsUnclosedFence(t *testing.T) {
	md := "## Summary\n\n- x\n\n## Findings\n\n### 1. [HIGH] Example\n\nsummary\n\n```http\nGET / HTTP/1.1\n"
	res := Gate(md)
	if res.OK() {
		t.Fatalf("gate accepted an unclosed packet block: %+v", res)
	}
	if !hasProblem(res, "unclosed") {
		t.Fatalf("gate error does not mention the unclosed block: %+v", res)
	}
}

// TestGateRejectsUnknownSeverity keeps the severity vocabulary closed; a typo
// silently changing triage priority is worse than a rejected report.
func TestGateRejectsUnknownSeverity(t *testing.T) {
	md := strings.Replace(renderedReport(t, nil), "[HIGH]", "[SEVERE]", 1)
	res := Gate(md)
	if res.OK() {
		t.Fatal("gate accepted an unknown severity")
	}
	if !hasProblem(res, "unknown severity") {
		t.Fatalf("gate error is not about the severity: %+v", res)
	}
}

// TestGateRejectsRequestWithoutHost: a request packet without Host cannot be
// replayed and is almost always a broken capture.
func TestGateRejectsRequestWithoutHost(t *testing.T) {
	md := "## Summary\n\n- x\n\n## Findings\n\n### 1. [HIGH] Example\n\nsummary\n\n```http\nGET /x HTTP/1.1\n\nbody\n```\n"
	res := Gate(md)
	if res.OK() {
		t.Fatalf("gate accepted a request without Host: %+v", res)
	}
	if !hasProblem(res, "Host") {
		t.Fatalf("gate error is not about Host: %+v", res)
	}
}
