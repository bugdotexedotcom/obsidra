package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMailboxesCRUDNeverLeaksPasswordsAndPreservesOnEdit(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}
	mux := http.NewServeMux()
	s.registerMailboxRoutes(mux)

	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingMailProfiles)
	})

	createBody := `{
		"id": "peakcode-zoho",
		"name": "PeakCode Zoho Pro",
		"kind": "corporate",
		"email": "info@peakcodesolutions.com",
		"plus_aliases": true,
		"imap_host": "imappro.zoho.com",
		"imap_port": 993,
		"imap_password": "SUPER_SECRET_MAIL_PW",
		"smtp_host": "smtppro.zoho.com",
		"smtp_port": 465,
		"smtp_tls_mode": "ssl",
		"proxy_url": "socks5h://puser:PROXY_SECRET@proxy.example:1080"
	}`
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/mailboxes", strings.NewReader(createBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/mailboxes status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "SUPER_SECRET_MAIL_PW") || strings.Contains(rec.Body.String(), "PROXY_SECRET") {
		t.Fatalf("POST response leaked secret: %s", rec.Body.String())
	}

	// Update without resending password -> existing password must stay intact
	updBody := `{
		"id": "peakcode-zoho",
		"name": "PeakCode Solutions (Zoho Pro)",
		"kind": "corporate",
		"email": "info@peakcodesolutions.com",
		"plus_aliases": true,
		"imap_host": "imappro.zoho.com",
		"imap_port": 993,
		"smtp_host": "smtppro.zoho.com",
		"smtp_port": 465,
		"smtp_tls_mode": "ssl"
	}`
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/mailboxes", strings.NewReader(updBody)))
	if rec2.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	var pub MailProfilePublic
	if err := json.Unmarshal(rec2.Body.Bytes(), &pub); err != nil {
		t.Fatal(err)
	}
	if !pub.HasIMAPPassword || !pub.HasSMTPPassword || pub.Domain != "peakcodesolutions.com" {
		t.Fatalf("unexpected public mailbox after edit: %+v", pub)
	}

	// Verify list never leaks secrets
	listRec := httptest.NewRecorder()
	mux.ServeHTTP(listRec, httptest.NewRequest(http.MethodGet, "/api/mailboxes", nil))
	if listRec.Code != http.StatusOK || strings.Contains(listRec.Body.String(), "SUPER_SECRET_MAIL_PW") {
		t.Fatalf("GET /api/mailboxes status=%d leaked=%v", listRec.Code, strings.Contains(listRec.Body.String(), "SUPER_SECRET_MAIL_PW"))
	}
}

func TestMintPlusAliasAndHeaderInjectionGuard(t *testing.T) {
	alias := mintPlusAlias("info@peakcodesolutions.com", "biz_userA")
	if !strings.HasPrefix(alias, "info+biz-usera-") || !strings.HasSuffix(alias, "@peakcodesolutions.com") {
		t.Fatalf("unexpected plus alias: %q", alias)
	}
	raw := string(buildRFC5322Message("info@peakcodesolutions.com", "target@example.com", MailSendRequest{
		Subject: "Hello\r\nBcc: evil@attacker.test",
		Body:    "test body",
	}))
	if strings.Contains(raw, "\r\nBcc:") {
		t.Fatalf("header injection not stripped: %q", raw)
	}
}
