package agent

import (
	"strings"
	"testing"
	"time"

	"obsidra/account"
)

// TestObsidraTestAccountConfirmRecordsOutOfBandVerification: in the 3h run the
// target's confirmation email arrived and workers completed the link themselves,
// but the vault stayed "pending_verification" because nothing could record an
// out-of-band confirmation. confirm() makes that first-class: a host-checked link
// (or the value) marks the account verified without echoing secrets.
func TestObsidraTestAccountConfirmRecordsOutOfBandVerification(t *testing.T) {
	vault := newFakeAccountVault(account.Account{
		ID: "a", Host: "target.example", Role: "viewer", Email: "a@example.test",
		Password: accountTestPassword, Provider: "mailtm", ProviderToken: accountTestToken,
		Status: "pending_verification",
	})
	core := newAccountToolForTest(vault, &fakeAccountMailbox{}, time.Now)

	// A foreign host must be refused and leave the vault untouched.
	res := callAccountTool(t, core, `{"action":"confirm","id":"a","link":"https://evil.example/confirm?token=abc"}`)
	if !res.IsError {
		t.Fatalf("foreign confirmation link accepted: %q", res.Flatten())
	}
	if vault.accounts["a"].Status != "pending_verification" {
		t.Fatalf("foreign link changed the status to %q", vault.accounts["a"].Status)
	}

	// The real host check + success path.
	res = callAccountTool(t, core, `{"action":"confirm","id":"a","link":"https://target.example/users/confirmation?confirmation_token=abc"}`)
	if res.IsError || vault.accounts["a"].Status != "verified" {
		t.Fatalf("confirm result=%q status=%q", res.Flatten(), vault.accounts["a"].Status)
	}
	assertNoAccountSecrets(t, res)
	if strings.Contains(res.Flatten(), "confirmation_token") {
		t.Fatalf("confirm echoed the single-use token: %q", res.Flatten())
	}

	// Value-only form (the token was already used in a browser/curl flow).
	vault.accounts["b"] = account.Account{ID: "b", Host: "target.example", Status: "pending_verification", Password: accountTestPassword}
	res = callAccountTool(t, core, `{"action":"confirm","id":"b","verification_value":"done"}`)
	if res.IsError || vault.accounts["b"].Status != "verified" {
		t.Fatalf("value-only confirm result=%q status=%q", res.Flatten(), vault.accounts["b"].Status)
	}

	// Nothing to record is an error, not a silent verification.
	res = callAccountTool(t, core, `{"action":"confirm","id":"a"}`)
	if !res.IsError {
		t.Fatalf("confirm without a link/value succeeded: %q", res.Flatten())
	}
}
