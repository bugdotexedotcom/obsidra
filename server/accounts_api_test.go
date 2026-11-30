package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newAccountsFixture brings up a real manager (tasks map + settings DB) with HOME pointed at
// a temp dir, so the vault file is per-test and never the operator's real one.
func newAccountsFixture(t *testing.T) (*Server, string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	t.Setenv("HOME", t.TempDir())
	for _, key := range []string{
		"OBSIDRA_TEST_EMAIL_PROVIDER", "OBSIDRA_MAILTM_BASE", "OBSIDRA_MAILTM_DOMAIN",
		"OBSIDRA_IMAP_HOST", "OBSIDRA_IMAP_PORT", "OBSIDRA_IMAP_USER", "OBSIDRA_IMAP_PASSWORD", "OBSIDRA_IMAP_TLS",
	} {
		t.Setenv(key, "")
	}
	t.Cleanup(func() {
		for _, key := range []string{
			settingTestEmailProvider, settingTestEmailMailTMBase, settingTestEmailMailTMDomain,
			settingTestEmailIMAPHost, settingTestEmailIMAPPort, settingTestEmailIMAPUser,
			settingTestEmailIMAPPassword, settingTestEmailIMAPTLS,
		} {
			_ = m.pg.SetSetting(key, "")
		}
	})
	s := &Server{m: m, jwtKey: []byte("accounts-api-test-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return s, token
}

func accountsRequest(t *testing.T, s *Server, token, method, path string, body any) (int, map[string]any, string) {
	t.Helper()
	var reader *strings.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = strings.NewReader(string(encoded))
	} else {
		reader = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out, rec.Body.String()
}

func TestAccountsAPIListsAddsRevealsAndDeletes(t *testing.T) {
	s, token := newAccountsFixture(t)

	code, body, raw := accountsRequest(t, s, token, http.MethodPost, "/api/accounts", map[string]any{
		"host": "https://acme.test/login", "email": "buyer@acme.test", "password": "pw-canary-7f3a", "role": "buyer",
	})
	if code != http.StatusCreated {
		t.Fatalf("add = %d: %s", code, raw)
	}
	accountMap, _ := body["account"].(map[string]any)
	id, _ := accountMap["id"].(string)
	if id == "" || accountMap["host"] != "acme.test" {
		t.Fatalf("add response = %v", body)
	}
	if strings.Contains(raw, "pw-canary-7f3a") {
		t.Fatal("the add response leaked the password")
	}

	code, body, raw = accountsRequest(t, s, token, http.MethodGet, "/api/accounts", nil)
	if code != http.StatusOK || body["total"].(float64) != 1 {
		t.Fatalf("list = %d: %s", code, raw)
	}
	if strings.Contains(raw, "pw-canary-7f3a") {
		t.Fatal("the list leaked the password")
	}

	for _, filter := range []string{"?host=acme", "?status=active", "?q=buyer@acme"} {
		code, body, raw = accountsRequest(t, s, token, http.MethodGet, "/api/accounts"+filter, nil)
		if code != http.StatusOK || body["total"].(float64) != 1 {
			t.Fatalf("filter %s = %d: %s", filter, code, raw)
		}
	}
	if code, body, _ = accountsRequest(t, s, token, http.MethodGet, "/api/accounts?host=other.test", nil); code != http.StatusOK || body["total"].(float64) != 0 {
		t.Fatalf("non-matching host filter = %d: %v", code, body)
	}
	if code, _, _ = accountsRequest(t, s, token, http.MethodGet, "/api/accounts?task=notanumber", nil); code != http.StatusBadRequest {
		t.Fatalf("bad task filter = %d, want 400", code)
	}

	code, body, raw = accountsRequest(t, s, token, http.MethodPost, "/api/accounts/"+id+"/reveal", nil)
	if code != http.StatusOK {
		t.Fatalf("reveal = %d: %s", code, raw)
	}
	revealed, _ := body["account"].(map[string]any)
	if revealed["password"] != "pw-canary-7f3a" {
		t.Fatalf("reveal did not return the password: %v", body)
	}

	// A live lease protects the account from delete; the refusal names the owner.
	vault, err := serverAccountVault()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Acquire(id, "task-9-worker-1", time.Hour); err != nil {
		t.Fatal(err)
	}
	code, body, _ = accountsRequest(t, s, token, http.MethodDelete, "/api/accounts/"+id, nil)
	if code != http.StatusConflict || body["lease_owner"] != "task-9-worker-1" {
		t.Fatalf("delete under a live lease = %d: %v", code, body)
	}
	if err := vault.Release(id, "task-9-worker-1"); err != nil {
		t.Fatal(err)
	}
	if code, _, raw = accountsRequest(t, s, token, http.MethodDelete, "/api/accounts/"+id, nil); code != http.StatusOK {
		t.Fatalf("delete after release = %d: %s", code, raw)
	}
	if code, body, _ = accountsRequest(t, s, token, http.MethodGet, "/api/accounts", nil); code != http.StatusOK || body["total"].(float64) != 0 {
		t.Fatalf("list after delete = %d: %v", code, body)
	}
}

// The vault holds credentials: every route must sit behind the same auth as the rest of
// the API, not be reachable from a bare localhost request.
func TestAccountsAPIRequiresAuthentication(t *testing.T) {
	s, _ := newAccountsFixture(t)
	for _, probe := range []struct{ method, path string }{
		{http.MethodGet, "/api/accounts"},
		{http.MethodGet, "/api/accounts/mail-settings"},
		{http.MethodPost, "/api/accounts/deadbeef/reveal"},
	} {
		req := httptest.NewRequest(probe.method, probe.path, strings.NewReader(""))
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without a token = %d, want 401", probe.method, probe.path, rec.Code)
		}
	}
}

func TestAccountsAPIRejectsAnEmptyAccount(t *testing.T) {
	s, token := newAccountsFixture(t)
	if code, _, _ := accountsRequest(t, s, token, http.MethodPost, "/api/accounts", map[string]any{"host": "acme.test"}); code != http.StatusBadRequest {
		t.Fatalf("add without any credential = %d, want 400", code)
	}
	if code, _, _ := accountsRequest(t, s, token, http.MethodPost, "/api/accounts", map[string]any{"host": "not a host", "email": "a@b.test"}); code != http.StatusBadRequest {
		t.Fatalf("invalid host = %d, want 400", code)
	}
}
