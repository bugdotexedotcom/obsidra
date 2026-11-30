package server

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"obsidra/db"
)

// escalationToolFixture creates one confirmed low finding (with a node so reports can
// be written), one separate high finding to fold, and a candidate escalation record.
func escalationToolFixture(t *testing.T) (*Server, *db.DB, int64, int64) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("escalation-tools", "escalation proposal test")
	if err != nil {
		t.Fatal(err)
	}
	st := d.Exploration(expID)
	nodeID, err := st.AddNode("finding", map[string]any{}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	var target, folded int64
	if err := d.QueryRow(`INSERT INTO findings(task_id,node_id,vulnclass,name,severity,status)
		VALUES(NULL,$1,'info-disclosure','Unauthenticated username enumeration','low','confirmed') RETURNING id`, nodeID).Scan(&target); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO findings(vulnclass,name,severity,status)
		VALUES('xss','DOM XSS on redirect.html','high','needs_review') RETURNING id`).Scan(&folded); err != nil {
		t.Fatal(err)
	}
	if err := d.UpsertFindingEscalation(&db.FindingEscalation{
		FindingID: target, Status: db.EscalationCandidateStatus, FromSeverity: "low",
		Hypothesis: "enumeration + DOM XSS reaches account takeover",
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM finding_escalations WHERE finding_id IN ($1,$2)`, target, folded)
		_, _ = d.Exec(`DELETE FROM findings WHERE id IN ($1,$2)`, target, folded)
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	return &Server{m: &Manager{pg: d}}, d, target, folded
}

func callEscalationTool(t *testing.T, srv *Server, worker bool, input string) {
	t.Helper()
	var tool = srv.toolConfirmFindingEscalation()
	if worker {
		tool = srv.toolUpdateFindingEscalation()
	}
	res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("tool transport error: %v", err)
	}
	if res.IsError {
		t.Fatalf("tool error: %s", res.Flatten())
	}
}

// TestEscalationIsProposalUntilTriagerConfirms pins the task-472 bug: the worker's
// escalated result immediately rewrote the finding's severity and report, so a low
// username-enumeration finding showed critical for ~20 minutes before triage. The
// worker now records a proposal; only the triager's confirmation applies severity,
// report and the chain identity, and folded findings are marked duplicate.
func TestEscalationIsProposalUntilTriagerConfirms(t *testing.T) {
	srv, d, target, folded := escalationToolFixture(t)

	callEscalationTool(t, srv, true, fmt.Sprintf(`{"finding_id":%d,"status":"escalated","severity":"critical","report":"# chain report","evidence":"hop1+hop2 proven","result":"ATO proven"}`, target))

	f, err := d.GetFinding(target)
	if err != nil || f == nil {
		t.Fatal(err)
	}
	if f.Severity != "low" {
		t.Fatalf("worker proposal changed canonical severity to %q before triage", f.Severity)
	}
	if f.Report != "" {
		t.Fatalf("worker proposal wrote the chain report before triage")
	}
	esc, err := d.GetFindingEscalation(target)
	if err != nil || esc == nil {
		t.Fatal(err)
	}
	if esc.Status != db.EscalationEscalated || esc.ProposedSeverity != "critical" || esc.ProposedReport == "" {
		t.Fatalf("proposal not recorded: %+v", esc)
	}

	callEscalationTool(t, srv, false, fmt.Sprintf(`{"finding_id":%d,"status":"escalated","evidence":"independently verified","result":"confirmed ATO","name":"Account takeover via enumeration + DOM XSS chain","vulnclass":"auth-bypass","folded_finding_ids":[%d]}`, target, folded))

	f, err = d.GetFinding(target)
	if err != nil || f == nil {
		t.Fatal(err)
	}
	if f.Severity != "critical" {
		t.Fatalf("confirmed severity = %q, want critical", f.Severity)
	}
	if f.Name != "Account takeover via enumeration + DOM XSS chain" || f.VulnClass != "auth-bypass" {
		t.Fatalf("confirmed identity = %q/%q", f.Name, f.VulnClass)
	}
	if f.Report != "independently verified" && f.Report == "" {
		t.Fatalf("confirmed report not applied: %q", f.Report)
	}
	ff, err := d.GetFinding(folded)
	if err != nil || ff == nil {
		t.Fatal(err)
	}
	if ff.Status != db.FindingDuplicate {
		t.Fatalf("folded finding status = %q, want duplicate", ff.Status)
	}
	esc, err = d.GetFindingEscalation(target)
	if err != nil || esc == nil {
		t.Fatal(err)
	}
	if esc.Model != "triager" || esc.Status != db.EscalationEscalated {
		t.Fatalf("confirmed escalation = %+v", esc)
	}
}
