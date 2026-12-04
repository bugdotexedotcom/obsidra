package account

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVaultSaveSessionRedactsSecretsAndRespectsLeases(t *testing.T) {
	v := NewVault(filepath.Join(t.TempDir(), "accounts.json"))
	if err := v.Save(Account{
		ID: "acct-a", Host: "api.example.com", Role: "member",
		Email: "a@example.test", Password: "super-secret-password", Status: "verified",
	}); err != nil {
		t.Fatal(err)
	}

	// Acquire lease as worker-1; worker-2 must be refused when saving session.
	if _, err := v.Acquire("acct-a", "worker-1", 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := v.SaveSession("acct-a", "worker-2", "sid=evil", "", "", "login", now); err == nil {
		t.Fatal("non-owner must not overwrite leased account session")
	}

	// Lease owner saves live session jar (cookie + bearer JWT + CSRF + recipe).
	pub, err := v.SaveSession(
		"acct-a", "worker-1",
		"sid=live-cookie-secret-999",
		"Bearer eyJhbGciOiJIUzI1NiJ9.live-jwt-secret",
		"csrf-secret-token-777",
		"POST /api/login -> Set-Cookie sid + X-CSRF-Token",
		now,
	)
	if err != nil {
		t.Fatalf("SaveSession: %v", err)
	}
	if !pub.HasLiveSession || pub.SessionLoginRecipe == "" || !pub.SessionVerifiedAt.Equal(now) {
		t.Fatalf("PublicAccount missing session metadata: %+v", pub)
	}

	// Redaction check: Account.MarshalJSON, Account.String, and PublicAccount MUST NEVER expose session secrets.
	revealed, err := v.RevealOwned("acct-a", "worker-1")
	if err != nil {
		t.Fatalf("RevealOwned: %v", err)
	}
	if revealed.SessionCookie != "sid=live-cookie-secret-999" ||
		revealed.SessionAuthHeader != "Bearer eyJhbGciOiJIUzI1NiJ9.live-jwt-secret" ||
		revealed.SessionCSRFToken != "csrf-secret-token-777" ||
		revealed.Password != "super-secret-password" {
		t.Fatalf("RevealOwned did not roundtrip session secrets cleanly: %+v", revealed)
	}

	pubJSON, _ := json.Marshal(pub)
	redactedJSON, _ := json.Marshal(revealed)
	for _, secret := range []string{"live-cookie-secret-999", "live-jwt-secret", "csrf-secret-token-777", "super-secret-password"} {
		if strings.Contains(string(pubJSON), secret) {
			t.Fatalf("PublicAccount leaked secret %q: %s", secret, pubJSON)
		}
		if strings.Contains(string(redactedJSON), secret) {
			t.Fatalf("Account.MarshalJSON leaked secret %q: %s", secret, redactedJSON)
		}
		if strings.Contains(revealed.String(), secret) {
			t.Fatalf("Account.String leaked secret %q: %s", secret, revealed.String())
		}
	}
}
