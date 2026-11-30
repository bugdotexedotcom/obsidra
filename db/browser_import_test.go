package db

import (
	"encoding/json"
	"strings"
	"testing"
)

// browserImportFixture creates an exploration with an origin fact and one
// endpoint asset, which is what the importer anchors its graph trail to.
func browserImportFixture(t *testing.T) (*DB, *ExplorationStore, int64, string) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("browser import", "keep imported bytes out of verified evidence")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	es := d.Exploration(expID)
	if _, err := es.AddNode("fact", map[string]any{"summary": "task root"}, 0, "origin", "test", nil); err != nil {
		t.Fatal(err)
	}
	url := "https://browser-import-test.example/api/items?x=1"
	assetID, err := d.Assets().UpsertEndpoint(UpsertEndpointReq{URL: url, Method: "POST"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	return d, es, assetID, url
}

func TestBrowserImportGraphIdempotentPerTrafficID(t *testing.T) {
	_, es, assetID, url := browserImportFixture(t)
	const trafficID = "browser-0123456789abcdef"

	hint1, intent1, err := es.BrowserImport(trafficID, "POST", url, assetID, false)
	if err != nil || hint1 == 0 || intent1 != 0 {
		t.Fatalf("first import hint=%d intent=%d err=%v", hint1, intent1, err)
	}
	hint2, intent2, err := es.BrowserImport(trafficID, "POST", url, assetID, false)
	if err != nil || hint2 != hint1 || intent2 != 0 {
		t.Fatalf("second import hint=%d intent=%d err=%v, want hint=%d intent=0", hint2, intent2, err, hint1)
	}

	hint3, intent3, err := es.BrowserImport(trafficID, "POST", url, assetID, true)
	if err != nil || hint3 != hint1 || intent3 == 0 {
		t.Fatalf("intent request hint=%d intent=%d err=%v", hint3, intent3, err)
	}
	_, intent4, err := es.BrowserImport(trafficID, "POST", url, assetID, true)
	if err != nil || intent4 != intent3 {
		t.Fatalf("intent import not idempotent: intent=%d err=%v, want %d", intent4, err, intent3)
	}

	hint, err := es.GetNode(hint1)
	if err != nil {
		t.Fatal(err)
	}
	if hint.Kind != "hint" || hint.State != "active" || hint.Origin != BrowserImportOrigin {
		t.Fatalf("hint node not marked imported: %+v", hint)
	}
	var hintPayload map[string]any
	if err := json.Unmarshal(hint.Payload, &hintPayload); err != nil {
		t.Fatal(err)
	}
	if hintPayload["traffic_id"] != trafficID {
		t.Fatalf("hint payload lost traffic id: %v", hintPayload)
	}
	if text, _ := hintPayload["text"].(string); !strings.Contains(text, "import") || !strings.Contains(text, "not") || !strings.Contains(text, "retest") {
		t.Fatalf("hint text does not warn about provenance: %q", text)
	}

	intent, err := es.GetNode(intent3)
	if err != nil {
		t.Fatal(err)
	}
	if intent.Kind != "intent" || intent.State != "open" || intent.Origin != BrowserImportOrigin || intent.Priority != 10 {
		t.Fatalf("intent node not marked imported: %+v", intent)
	}
	var intentPayload map[string]any
	if err := json.Unmarshal(intent.Payload, &intentPayload); err != nil {
		t.Fatal(err)
	}
	if intentPayload["traffic_id"] != trafficID {
		t.Fatalf("intent payload lost traffic id: %v", intentPayload)
	}
	summary, _ := intentPayload["summary"].(string)
	if !strings.Contains(summary, trafficID) || !strings.Contains(summary, "traffic_get") {
		t.Fatalf("intent summary does not point the worker at the imported exchange: %q", summary)
	}

	for _, nodeID := range []int64{hint1, intent3} {
		var anchored int
		if err := es.db.QueryRow(`SELECT count(*) FROM exploration_anchors WHERE node_id=$1 AND asset_id=$2`, nodeID, assetID).Scan(&anchored); err != nil {
			t.Fatal(err)
		}
		if anchored != 1 {
			t.Fatalf("node %d anchored=%d, want 1", nodeID, anchored)
		}
	}
	var originID int64
	if err := es.db.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='origin'`, es.expID).Scan(&originID); err != nil {
		t.Fatal(err)
	}
	var edges int
	if err := es.db.QueryRow(`SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel='derived_from' AND dst_id=$3`, es.expID, originID, intent3).Scan(&edges); err != nil {
		t.Fatal(err)
	}
	if edges != 1 {
		t.Fatalf("derived_from edges=%d, want 1", edges)
	}
	var hints int
	if err := es.db.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='hint' AND origin=$2`, es.expID, BrowserImportOrigin).Scan(&hints); err != nil {
		t.Fatal(err)
	}
	if hints != 1 {
		t.Fatalf("import created %d hints, want 1", hints)
	}
}

func TestBrowserImportRejectsMissingIdentity(t *testing.T) {
	_, es, assetID, url := browserImportFixture(t)
	if _, _, err := es.BrowserImport("", "POST", url, assetID, false); err == nil {
		t.Fatal("empty traffic id was accepted")
	}
	if _, _, err := es.BrowserImport("browser-x", "POST", "", assetID, false); err == nil {
		t.Fatal("empty url was accepted")
	}
}
