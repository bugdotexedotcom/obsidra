package db

import "testing"

// TestAddNodeSkipsMissingAnchors: an intent can carry an asset id that was deleted
// or merged after it was captured. That stale edge must not abort the fact write.
func TestAddNodeSkipsMissingAnchors(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("anchor integrity", "stale asset ids must not lose facts")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	es := d.Exploration(expID)

	validID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "anchor-test.example"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM assets WHERE id=$1`, validID) })

	const missingID = 999999999
	nodeID, err := es.AddNode(KindFact, map[string]any{"summary": "fact with one stale anchor"}, 0, "confirmed", "worker", []int64{validID, missingID})
	if err != nil {
		t.Fatalf("AddNode with a stale anchor must not fail: %v", err)
	}
	var anchored int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_anchors WHERE node_id=$1`, nodeID).Scan(&anchored); err != nil {
		t.Fatal(err)
	}
	if anchored != 1 {
		t.Fatalf("anchors = %d, want only the existing asset", anchored)
	}

	if err := es.Anchor(nodeID, missingID); err != nil {
		t.Fatalf("Anchor with a stale asset must not fail: %v", err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM exploration_anchors WHERE node_id=$1`, nodeID).Scan(&anchored); err != nil {
		t.Fatal(err)
	}
	if anchored != 1 {
		t.Fatalf("anchors after stale Anchor = %d, want 1", anchored)
	}
}
