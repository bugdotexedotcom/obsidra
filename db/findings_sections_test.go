package db

import (
	"testing"
)

// Recording a finding now carries the deliverable sections and, for a class no platform
// pays for, the acceptance verdict. Both must survive the write and be readable back from
// the row and from the node payload the report renders.
func TestRecordFindingCarriesReportSectionsAndAcceptance(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("acceptance test", "section capture")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id = $1`, expID) })

	recorded, err := d.Exploration(expID).RecordFinding(t.Context(), RecordFindingInput{
		ExplorationID: expID, VulnClass: "SQL injection", Name: "Blind SQLi in product id", Severity: "high",
		Summary: "Time-based injection in the product filter", Evidence: "0.5s delay with sleep(5)",
		Description: "The product filter concatenates the id parameter into the query.",
		Impact:      "Any unauthenticated user can read the full product table.",
		Remediation: "Bind the parameter with a prepared statement.",
	})
	if err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(recorded.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if f.Description != "The product filter concatenates the id parameter into the query." ||
		f.Impact != "Any unauthenticated user can read the full product table." ||
		f.Remediation != "Bind the parameter with a prepared statement." {
		t.Fatalf("sections not stored: %+v", f)
	}
	if f.Status != FindingPending || f.AcceptanceReason != "" {
		t.Fatalf("an accepted finding must stay pending with no reason, got %q %q", f.Status, f.AcceptanceReason)
	}
	// The report renders from the node payload, so the sections must be there too.
	nodes, err := d.Exploration(expID).ListByKind(KindFinding, 10)
	if err != nil {
		t.Fatal(err)
	}
	var payload []byte
	for _, n := range nodes {
		if n.ID == recorded.NodeID {
			payload = n.Payload
		}
	}
	if payload == nil {
		t.Fatalf("finding node %d not found", recorded.NodeID)
	}
	for _, want := range []string{`"description"`, `"impact"`, `"remediation"`, "prepared statement"} {
		if !containsFoldBytes(payload, want) {
			t.Errorf("node payload is missing %s: %s", want, payload)
		}
	}

	// A quarantined class records the verdict, keeps the row, and carries its reason.
	blocked, err := d.Exploration(expID).RecordFinding(t.Context(), RecordFindingInput{
		ExplorationID: expID, VulnClass: "clickjacking", Name: "Login frameable", Severity: "low",
		Summary: "X-Frame-Options missing", Evidence: "iframe loads", Description: "d", Impact: "i", Remediation: "r",
		Status: FindingQuarantined, AcceptanceReason: "clickjacking is not paid on its own",
	})
	if err != nil {
		t.Fatal(err)
	}
	q, err := d.GetFinding(blocked.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if q.Status != FindingQuarantined || q.AcceptanceReason == "" {
		t.Fatalf("quarantine not stored: %+v", q)
	}
	if ValidFindingStatus(FindingQuarantined) != true {
		t.Error("quarantined must be a known triage state so an operator can release it")
	}
}

// The report path asks for the triage state of every finding of a task; the helper must
// return them by node id so a rejected finding can be left out of the deliverable.
func TestFindingStatusByNodeAndDeliverable(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("status test", "deliverable filter")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id = $1`, expID) })
	store := d.Exploration(expID)

	keep, err := store.RecordFinding(t.Context(), RecordFindingInput{ExplorationID: expID, VulnClass: "IDOR", Summary: "keep", Severity: "medium"})
	if err != nil {
		t.Fatal(err)
	}
	drop, err := store.RecordFinding(t.Context(), RecordFindingInput{ExplorationID: expID, VulnClass: "clickjacking", Summary: "drop", Severity: "low", Status: FindingQuarantined, AcceptanceReason: "unpaid class"})
	if err != nil {
		t.Fatal(err)
	}
	// Link both to a task so the per-task query sees them.
	task, err := d.CreateTask("status task", "deliverable filter", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id = $1`, task.ID) })
	for _, id := range []int64{keep.FindingID, drop.FindingID} {
		if _, err := d.Exec(`UPDATE findings SET task_id = $1 WHERE id = $2`, task.ID, id); err != nil {
			t.Fatal(err)
		}
	}

	statuses, err := d.FindingStatusByNode(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if statuses[keep.NodeID] != FindingPending || statuses[drop.NodeID] != FindingQuarantined {
		t.Fatalf("statuses = %v", statuses)
	}
	if DeliverableFindingStatus(statuses[keep.NodeID]) {
		t.Error("a pending finding must not reach the deliverable before triage")
	}
	if !DeliverableFindingStatus(FindingConfirmed) {
		t.Error("a confirmed finding belongs in the deliverable")
	}
	if DeliverableFindingStatus(statuses[drop.NodeID]) {
		t.Error("a quarantined finding must not reach the deliverable")
	}
	for _, st := range []string{FindingFalsePositive, FindingIgnored, FindingDuplicate} {
		if DeliverableFindingStatus(st) {
			t.Errorf("%s must be excluded from the deliverable", st)
		}
	}
}

func containsFoldBytes(b []byte, want string) bool {
	return len(want) == 0 || (len(b) > 0 && indexFold(string(b), want) >= 0)
}

func indexFold(haystack, needle string) int {
	h, n := []rune(lowerASCII(haystack)), []rune(lowerASCII(needle))
	for i := 0; i+len(n) <= len(h); i++ {
		match := true
		for j := range n {
			if h[i+j] != n[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func lowerASCII(s string) string {
	out := []rune(s)
	for i, r := range out {
		if r >= 'A' && r <= 'Z' {
			out[i] = r + ('a' - 'A')
		}
	}
	return string(out)
}
