package server

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func TestUpdateFindingReportSchemaRefreshIncludesPOE(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	row, err := pg.GetTool("update_finding_report")
	if err != nil || row == nil {
		t.Fatalf("tool row: %v", err)
	}
	var schema map[string]any
	if err := json.Unmarshal(row.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	props, _ := schema["properties"].(map[string]any)
	delete(props, "poe_level")
	delete(props, "evidence_quotes")
	raw, _ := json.Marshal(schema)
	agents, _ := json.Marshal(row.Agents)
	if err := pg.UpdateTool(row.Key, row.Description, raw, agents, row.Enabled); err != nil {
		t.Fatal(err)
	}
	// The refresh is one-shot and its guard flag moves with each migration version.
	// Deleting one historical key (v8_poe_params) no longer re-arms it: the current
	// v9 flag is already set, so refreshBuiltinToolSchemas returns early and the
	// stripped properties are never restored. Clear every refresh flag so the test
	// exercises the migration path it claims to.
	if _, err := pg.Exec(`DELETE FROM settings WHERE key='tool_schema_version' OR key LIKE 'tool_schema_refresh_%'`); err != nil {
		t.Fatal(err)
	}
	s.refreshBuiltinToolSchemas()
	row, err = pg.GetTool("update_finding_report")
	if err != nil || row == nil {
		t.Fatalf("reload tool: %v", err)
	}
	var refreshed map[string]any
	if err := json.Unmarshal(row.Schema, &refreshed); err != nil {
		t.Fatal(err)
	}
	refreshedProps, _ := refreshed["properties"].(map[string]any)
	for _, key := range []string{"poe_level", "evidence_quotes"} {
		if _, ok := refreshedProps[key]; !ok {
			t.Fatalf("refreshed schema missing %s: %s", key, row.Schema)
		}
	}
}

func TestUpdateFindingReportRejectsStringPOE(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	raw := []byte(`{"finding_id":` + jsonNumber(f.NodeID) + `,"report":"x","poe_level":"3"}`)
	res, err := s.toolUpdateFindingReport().Call(t.Context(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "invalid update_finding_report input") {
		t.Fatalf("string poe_level was not rejected: %s", res.Flatten())
	}
}

func jsonNumber(n int64) string { return strconv.FormatInt(n, 10) }
