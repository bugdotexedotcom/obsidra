package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"obsidra/db"
)

// TestInsertAssetsEndpointIPFallback is a regression test for the asset API's
// endpoint IP fallback. The shared ingest path keeps the agent's semantics
// (the endpoint upsert uses service_ip only), while this API has historically
// accepted ip as the endpoint's enrichment IP; the adapter restores that
// fallback. The endpoint asset must retain the IP, and the task auto-scope
// (which falls back to ip on its own) must record it.
func TestInsertAssetsEndpointIPFallback(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	// Registered as a cleanup, not deferred: a deferred Close runs before every
	// t.Cleanup, so the database cleanups below would hit a closed pool, fail
	// silently and strand their rows in the shared test database.
	t.Cleanup(func() { _ = m.Close() })

	task, err := m.CreateTaskWithOptions("endpoint ip fallback", "regression", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	// The new scope model does not widen authorization from discovery: the URL host must
	// be declared before insert_assets may auto-scope the endpoint (or its IP fallback).
	if _, err := m.pg.Assets().AddAgentScope(taskID, "ip", "203.0.113.9", "test target", "manual"); err != nil {
		t.Fatalf("declare target scope: %v", err)
	}

	// URL host is an IP literal so the auto-scope cannot use the URL host and
	// must fall back to the item's IP — proving both the upsert and the scope
	// see the fallback value.
	ip := "198.51.100.77"
	body, err := json.Marshal(map[string]any{
		"task_id": taskID,
		"assets": []map[string]any{{
			"type":   "endpoint",
			"url":    "http://203.0.113.9:8080/api",
			"method": "GET",
			"ip":     ip,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	req := httptest.NewRequest(http.MethodPost, "/api/assets", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	s.insertAssets(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Results []struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"results"`
		Errors []struct {
			Error string `json:"error"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response=%q err=%v", rec.Body.String(), err)
	}
	if len(out.Errors) != 0 || len(out.Results) != 1 || out.Results[0].ID <= 0 || out.Results[0].Type != "endpoint" {
		t.Fatalf("unexpected outcome: %s", rec.Body.String())
	}

	assets, err := m.pg.Assets().GetByIDs([]int64{out.Results[0].ID})
	if err != nil || len(assets) != 1 {
		t.Fatalf("asset fetch: n=%d err=%v", len(assets), err)
	}
	if assets[0].IP != ip {
		t.Fatalf("endpoint asset IP=%q, want %q (ip must fall back to service_ip)", assets[0].IP, ip)
	}

	scopes, err := m.pg.Assets().ListTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	foundAuto := false
	for _, sc := range scopes {
		if sc.Kind == "ip" && sc.Net == ip+"/32" && sc.Source == "auto" {
			foundAuto = true
		}
	}
	if !foundAuto {
		t.Fatalf("auto-scope=%+v, want an auto ip scope %s/32 for the endpoint's fallback IP", scopes, ip)
	}
}
