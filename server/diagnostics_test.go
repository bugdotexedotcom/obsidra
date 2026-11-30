package server

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"obsidra/db"
)

// TestDiagnosticsHTTP pins the read-only health surface: every check reports an
// id, a level and a message, and a healthy database reads as ok.
func TestDiagnosticsHTTP(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	m := &Manager{pg: d}
	s := &Server{m: m, jwtKey: []byte("diagnostics-test-key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("GET", "/api/diagnostics", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/diagnostics = %d, body %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Items []struct {
			ID    string `json:"id"`
			OK    bool   `json:"ok"`
			Level string `json:"level"`
			Msg   string `json:"msg"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not the diagnostics payload: %v (%s)", err, rec.Body.String())
	}
	seen := map[string]bool{}
	for _, it := range body.Items {
		if it.ID == "" || it.Level == "" || it.Msg == "" {
			t.Errorf("diagnostic item is incomplete: %+v", it)
		}
		seen[it.ID] = true
	}
	for _, want := range []string{"database", "llm_profiles", "skills", "workspace", "traffic_capture", "audit_chain", "secret_encryption"} {
		if !seen[want] {
			t.Errorf("diagnostics missing check %q; got %v", want, seen)
		}
	}
	for _, it := range body.Items {
		if it.ID == "database" && (!it.OK || it.Level != "ok") {
			t.Fatalf("database check = %+v, want ok against a reachable database", it)
		}
		// The test process configures no master key, so the check must be a warn
		// telling the operator how to turn encryption on.
		if it.ID == "secret_encryption" && it.Level != "warn" {
			t.Fatalf("secret_encryption check = %+v, want warn without a master key", it)
		}
	}
}
