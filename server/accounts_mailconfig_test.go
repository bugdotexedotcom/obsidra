package server

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obsidra/account"
)

// The UI must work inside the shipped container, whose compose file injects
// OBSIDRA_TEST_EMAIL_PROVIDER=mailtm: the DB layer therefore has to win over the
// environment, and the env file is never written.
func TestMailSettingsDBLayerWinsOverTheEnvironment(t *testing.T) {
	s, token := newAccountsFixture(t)
	t.Setenv("OBSIDRA_TEST_EMAIL_PROVIDER", "mailtm")

	code, body, raw := accountsRequest(t, s, token, http.MethodPut, "/api/accounts/mail-settings", map[string]any{
		"provider":      "imap",
		"imap_host":     "imap.gmail.com",
		"imap_port":     993,
		"imap_user":     "me@gmail.com",
		"imap_password": "gmail-app-password-canary",
		"imap_tls":      true,
	})
	if code != http.StatusOK {
		t.Fatalf("put = %d: %s", code, raw)
	}
	if body["provider"] != "imap" || body["has_password"] != true {
		t.Fatalf("payload = %v", body)
	}
	if strings.Contains(raw, "gmail-app-password-canary") {
		t.Fatal("the settings payload leaked the app password")
	}
	sources, _ := body["sources"].(map[string]any)
	if sources["provider"] != "db" || sources["imap_host"] != "db" {
		t.Fatalf("sources = %v", sources)
	}

	code, body, raw = accountsRequest(t, s, token, http.MethodGet, "/api/accounts/mail-settings", nil)
	if code != http.StatusOK || body["provider"] != "imap" || body["imap_host"] != "imap.gmail.com" {
		t.Fatalf("get = %d: %v", code, body)
	}
	if strings.Contains(raw, "gmail-app-password-canary") {
		t.Fatal("the settings GET leaked the app password")
	}

	// The tool path sees the same layered configuration.
	cfg, err := s.m.accountConfigForTool()
	if err != nil {
		t.Fatalf("accountConfigForTool: %v", err)
	}
	if cfg.Provider != "imap" || cfg.IMAPPassword != "gmail-app-password-canary" || cfg.IMAPPort != 993 {
		t.Fatalf("tool config = %+v", cfg)
	}
}

// The mail.tm branch of the loader is the default provider in the shipped compose file;
// the tool must still see it through the layered loader.
func TestMailSettingsMailTMIsUsableByTheTool(t *testing.T) {
	s, token := newAccountsFixture(t)
	if code, _, raw := accountsRequest(t, s, token, http.MethodPut, "/api/accounts/mail-settings", map[string]any{"provider": "mailtm"}); code != http.StatusOK {
		t.Fatalf("put mailtm = %d: %s", code, raw)
	}
	cfg, err := s.m.accountConfigForTool()
	if err != nil || cfg.Provider != "mailtm" {
		t.Fatalf("tool config = %+v, %v", cfg, err)
	}
}

func TestMailSettingsRejectsBadInput(t *testing.T) {
	s, token := newAccountsFixture(t)
	for name, patch := range map[string]map[string]any{
		"unknown provider":        {"provider": "zoho"},
		"incomplete imap":         {"provider": "imap", "imap_host": "", "imap_user": "", "imap_password": ""},
		"imap without a password": {"provider": "imap", "imap_host": "imap.gmail.com", "imap_port": 993, "imap_user": "me@gmail.com"},
		"unknown field":           {"imap_password": "x", "typo_field": true},
	} {
		if code, _, _ := accountsRequest(t, s, token, http.MethodPut, "/api/accounts/mail-settings", patch); code != http.StatusBadRequest {
			t.Fatalf("%s = %d, want 400", name, code)
		}
	}
}

func TestMailSettingsTestEndpoint(t *testing.T) {
	s, token := newAccountsFixture(t)
	if code, _, _ := accountsRequest(t, s, token, http.MethodPost, "/api/accounts/mail-settings/test", map[string]any{"provider": "manual"}); code != http.StatusBadRequest {
		t.Fatal("manual provider has no mailbox to test")
	}
	code, body, raw := accountsRequest(t, s, token, http.MethodPost, "/api/accounts/mail-settings/test", map[string]any{
		"provider": "imap", "imap_host": "127.0.0.1", "imap_port": 1,
		"imap_user": "me@gmail.com", "imap_password": "canary", "imap_tls": true,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("unreachable host = %d: %s", code, raw)
	}
	if strings.Contains(raw, "canary") {
		t.Fatal("the probe error leaked the password")
	}
	if ok, _ := body["ok"].(bool); ok {
		t.Fatalf("a failed probe must not report ok: %v", body)
	}
}

// A legacy or unreadable env file must not break the card: it is reported by warning and
// the saved settings can still be used to fix it.
func TestMailSettingsReportsALegacyEnvFile(t *testing.T) {
	s, token := newAccountsFixture(t)
	_, envPath, err := account.DefaultPaths()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(envPath), 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := []byte("OBSIDRA_TEST_EMAIL_PROVIDER=zoho\nOBSIDRA_TEST_EMAIL_IMAP_HOST=imap.legacy.test\n")
	if err := os.WriteFile(envPath, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	code, body, _ := accountsRequest(t, s, token, http.MethodGet, "/api/accounts/mail-settings", nil)
	if code != http.StatusOK {
		t.Fatalf("get with a legacy file = %d: %v", code, body)
	}
	if warning, _ := body["warning"].(string); warning == "" {
		t.Fatalf("a legacy file must be reported as a warning: %v", body)
	}
	before, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, _ := accountsRequest(t, s, token, http.MethodPut, "/api/accounts/mail-settings", map[string]any{"provider": "manual"}); code != http.StatusOK {
		t.Fatalf("saving over a legacy file = %d, want 200", code)
	}
	after, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("saving settings rewrote the env file; it must never be written")
	}
}

// The base alias is what an opted-in task derives its addresses from. It lives beside the
// mail settings but applies only to tasks that opted in, so it round-trips through the card
// without changing the provider, and a malformed base is refused at save time rather than
// stranding the first opted-in task.
func TestMailSettingsRoundTripsTheResearcherAlias(t *testing.T) {
	s, token := newAccountsFixture(t)

	_, before, _ := accountsRequest(t, s, token, http.MethodGet, "/api/accounts/mail-settings", nil)
	providerBefore, _ := before["provider"].(string)

	code, body, raw := accountsRequest(t, s, token, http.MethodPut, "/api/accounts/mail-settings", map[string]any{
		"researcher_alias": "bugdotexe@wearehackerone.com",
	})
	if code != http.StatusOK {
		t.Fatalf("save researcher alias = %d: %s", code, raw)
	}
	if got, _ := body["researcher_alias"].(string); got != "bugdotexe@wearehackerone.com" {
		t.Fatalf("saved researcher_alias = %q", got)
	}
	// The alias lives beside the provider config, not in it: saving it must not move the
	// provider, whatever the lower layers resolve it to.
	if provider, _ := body["provider"].(string); provider != providerBefore {
		t.Fatalf("saving the alias changed the provider from %q to %q", providerBefore, provider)
	}

	code, body, _ = accountsRequest(t, s, token, http.MethodGet, "/api/accounts/mail-settings", nil)
	if got, _ := body["researcher_alias"].(string); code != http.StatusOK || got != "bugdotexe@wearehackerone.com" {
		t.Fatalf("read back researcher_alias = %q (status %d)", got, code)
	}

	// The Bugcrowd family has its own base and round-trips the same way.
	code, body, raw = accountsRequest(t, s, token, http.MethodPut, "/api/accounts/mail-settings", map[string]any{
		"researcher_alias_bugcrowd": "bugdotexe@bugcrowdninja.com",
	})
	if code != http.StatusOK {
		t.Fatalf("save bugcrowd base = %d: %s", code, raw)
	}
	if got, _ := body["researcher_alias_bugcrowd"].(string); got != "bugdotexe@bugcrowdninja.com" {
		t.Fatalf("saved researcher_alias_bugcrowd = %q", got)
	}
	// It is a separate setting: saving it must not disturb the HackerOne base.
	if got, _ := body["researcher_alias"].(string); got != "bugdotexe@wearehackerone.com" {
		t.Fatalf("hackerone base changed to %q", got)
	}
	if code, _, _ := accountsRequest(t, s, token, http.MethodPut, "/api/accounts/mail-settings", map[string]any{
		"researcher_alias_bugcrowd": "bugdotexe+tag@bugcrowdninja.com",
	}); code != http.StatusBadRequest {
		t.Fatalf("a tagged bugcrowd base was accepted (status %d)", code)
	}

	// An already-tagged or non-address base would make every derived address ambiguous.
	for _, bad := range []string{"agent+tag@example.test", "not-an-address"} {
		if code, _, _ := accountsRequest(t, s, token, http.MethodPut, "/api/accounts/mail-settings", map[string]any{
			"researcher_alias": bad,
		}); code != http.StatusBadRequest {
			t.Fatalf("saving the base %q = %d, want 400", bad, code)
		}
	}
}
