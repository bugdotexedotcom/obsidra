package server

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"obsidra/db"
)

// TestAuditChainVerifyHTTP pins the read-only verification endpoint: it runs the
// chain re-derivation and reports the result as JSON.
func TestAuditChainVerifyHTTP(t *testing.T) {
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
	s := &Server{m: m, jwtKey: []byte("audit-verify-test-key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("GET", "/api/audit/verify", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/audit/verify = %d, body %s", rec.Code, rec.Body.String())
	}
	var body struct {
		OK       bool  `json:"ok"`
		Checked  int64 `json:"checked"`
		BrokenID int64 `json:"broken_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not the verification result: %v (%s)", err, rec.Body.String())
	}
	if !body.OK {
		t.Fatalf("Verification reported a broken chain at id %d after %d links", body.BrokenID, body.Checked)
	}
}
