package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"obsidra/db"
)

// confirmReportFixture marks the report fixture's finding as accepted evidence: the
// deliverable/report path is an allowlist now, so a pending finding is correctly
// omitted and the traffic-rendering assertions need a confirmed finding.
func confirmReportFixture(t *testing.T, s *Server, f *db.RecordedFinding) {
	t.Helper()
	if _, err := s.m.pg.SetFindingReportByNodeID(f.NodeID, "# report"); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetFindingVerification(f.FindingID, db.VerificationVerified, 3, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.SetFindingStatus(f.FindingID, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}
}

// TestReportRendersBoundTrafficPackets: the report endpoint must turn the
// finding's bound traffic into replayable request/response packets. The data is
// already in finding_traffic; before this the report only echoed model prose.
func TestReportRendersBoundTrafficPackets(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	seedServerEvidenceFlow(t, s, "report-proof", []byte("paid"))
	if _, err := s.evidenceStore().Bind(context.Background(), f.FindingID,
		[]db.TrafficRef{{TrafficID: "report-proof", Role: "proof", Note: "proof note"}}); err != nil {
		t.Fatalf("bind traffic: %v", err)
	}
	confirmReportFixture(t, s, f)
	var taskID int64
	if err := s.m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, f.FindingID).Scan(&taskID); err != nil {
		t.Fatalf("read finding task: %v", err)
	}
	rec := request("GET", "/api/report?task="+strconv.FormatInt(taskID, 10), "")
	if rec.Code != 200 {
		t.Fatalf("report = %d, body %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"POST / HTTP/1.1",
		"Host: evidence.local",
		"HTTP/1.1 200 OK",
		"Captured request (proof)",
		"proof note",
		"paid", // the captured response body, seeded by the fixture
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("report does not contain %q:\n%s", want, body)
		}
	}
}

type gateReply struct {
	OK       bool     `json:"ok"`
	Errors   []string `json:"errors"`
	Warnings []string `json:"warnings"`
}

// TestReportValidateAcceptsBoundTraffic: the validation endpoint is what a
// delivery flow calls before submitting; a report with real packets is OK.
func TestReportValidateAcceptsBoundTraffic(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	seedServerEvidenceFlow(t, s, "validate-proof", []byte("paid"))
	if _, err := s.evidenceStore().Bind(context.Background(), f.FindingID,
		[]db.TrafficRef{{TrafficID: "validate-proof", Role: "proof", Note: "proof note"}}); err != nil {
		t.Fatalf("bind traffic: %v", err)
	}
	confirmReportFixture(t, s, f)
	var taskID int64
	if err := s.m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, f.FindingID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	rec := request("GET", "/api/report/validate?task="+strconv.FormatInt(taskID, 10), "")
	if rec.Code != 200 {
		t.Fatalf("validate = %d, body %s", rec.Code, rec.Body.String())
	}
	var res gateReply
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode: %v (%s)", err, rec.Body.String())
	}
	if !res.OK || len(res.Errors) != 0 {
		t.Fatalf("gate rejected a report with bound traffic: %+v", res)
	}
}

// TestReportValidateWarnsOnModelAuthoredProof: without captured traffic the
// report is deliverable but the gate says the proof is not replayable.
func TestReportValidateWarnsOnModelAuthoredProof(t *testing.T) {
	s, f, request := trafficEvidenceServer(t)
	confirmReportFixture(t, s, f)
	var taskID int64
	if err := s.m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, f.FindingID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	rec := request("GET", "/api/report/validate?task="+strconv.FormatInt(taskID, 10), "")
	if rec.Code != 200 {
		t.Fatalf("validate = %d, body %s", rec.Code, rec.Body.String())
	}
	var res gateReply
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !res.OK {
		t.Fatalf("model-authored report should stay deliverable: %+v", res)
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "model-authored") {
			found = true
		}
	}
	if !found {
		t.Fatalf("gate did not warn about model-authored proof: %+v", res)
	}
}
