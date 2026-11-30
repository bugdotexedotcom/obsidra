package account

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProbeMailTMUsesTheProviderSelfCheck(t *testing.T) {
	t.Setenv("OBSIDRA_TEST_EMAIL_PROVIDER", "")
	t.Setenv("OBSIDRA_MAILTM_BASE", "")
	_, base := startTranscript(t,
		fx("GET", "/domains", 1, fxDomains),
		fx("POST", "/accounts", 1, fxAccountCreated),
		fx("POST", "/token", 1, fxTokenOK),
		fx("DELETE", "/accounts/"+fxAcctID, 1, fxDeleted),
	)
	detail, err := Probe(context.Background(), Config{Provider: "mailtm", MailTMBase: base})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if !strings.Contains(detail, fxAcctID) {
		t.Fatalf("detail = %q, want it to name the self-check inbox", detail)
	}
	for _, secret := range []string{tokenCanary, passwordCanary} {
		if strings.Contains(detail, secret) {
			t.Fatalf("probe detail leaked a credential")
		}
	}
}

func TestProbeMailTMReportsAProviderFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer server.Close()
	if _, err := Probe(context.Background(), Config{Provider: "mailtm", MailTMBase: server.URL}); err == nil {
		t.Fatal("a failing mail.tm endpoint must fail the probe")
	}
}

func TestProbeManualIsAClientError(t *testing.T) {
	if _, err := Probe(context.Background(), Config{Provider: "manual"}); err == nil {
		t.Fatal("manual provider has no mailbox to test")
	}
}

func TestProbeIMAPFailsFastWhenUnreachable(t *testing.T) {
	cfg := Config{Provider: "imap", IMAPHost: "127.0.0.1", IMAPPort: 1, IMAPUser: "user@example.test", IMAPPassword: "secret-canary", IMAPTLS: true}
	started := time.Now()
	_, err := Probe(context.Background(), cfg)
	if err == nil {
		t.Fatal("an unreachable IMAP host must fail the probe")
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("probe took %v; it must fail fast", elapsed)
	}
	if strings.Contains(err.Error(), "secret-canary") {
		t.Fatal("probe error leaked the IMAP password")
	}
}
