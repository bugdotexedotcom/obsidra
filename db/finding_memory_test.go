package db

import (
	"context"
	"testing"
)

// TestAddFindingRecordsWorkedMemory: a confirmed finding is the strongest signal that a
// technique works on a host, so the finding write must leave cross-task memory behind.
func TestAddFindingRecordsWorkedMemory(t *testing.T) {
	d := costDB(t)
	ctx := context.Background()
	host := "win.mem4.test"
	if _, err := d.Exec(`INSERT INTO assets (type, domain, root_domain) VALUES ('subdomain',$1,'mem4.test')`, host); err != nil {
		t.Fatal(err)
	}
	var assetID int64
	if err := d.QueryRow(`SELECT id FROM assets WHERE domain=$1`, host).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFinding(0, 0, "idor", "Order object id", "high", "changing the order id returns another tenant's order", "A/B response diff", "work#1", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	class := "idor"
	got, err := d.SearchHuntMemory(ctx, HuntMemoryQuery{Host: host, Class: &class})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("memory rows = %d, want the finding recorded as a win", len(got))
	}
	m := got[0]
	if m.Successes != 1 || m.LastOutcome != HuntWorked || m.Technique != "Order object id" {
		t.Fatalf("memory = %+v, want a worked idor with the finding name", m)
	}
}
