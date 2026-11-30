package agent

import (
	"strings"
	"testing"

	"obsidra/account"
)

// TestResearcherAliasRegistrationDoesNotReuseAnExistingAddress: the alias index was
// derived from the loop position inside one register call, so a later 1-account
// register re-derived "user-1" — task 467 ended up with two accounts sharing
// bugdotexe+task467-user-1@wearehackerone.com, and the poller could not attribute
// verification mail to one of them.
func TestResearcherAliasRegistrationDoesNotReuseAnExistingAddress(t *testing.T) {
	const existing = "bugdotexe+task412-viewer-1@wearehackerone.com"
	vault := newFakeAccountVault(account.Account{
		ID: "old", Host: "www.example.test", Provider: "imap", Email: existing,
		TaskID: 412, Role: "viewer", Status: "pending_verification",
	})
	mailbox := &fakeAccountMailbox{}
	runtime := familyRuntime(t, vault, mailbox, account.IdentityResearcherAlias, account.AliasFamilyHackerOne)

	if msg := runAccountInput(t, runtime, 412, accountToolInput{Action: "register", Host: "www.example.test", Role: "viewer", Count: 1}); msg != "" {
		t.Fatalf("register failed: %s", msg)
	}
	var newEmail string
	for _, rec := range vault.accounts {
		if rec.ID != "old" {
			newEmail = rec.Email
		}
	}
	if newEmail == "" {
		t.Fatal("no account was registered")
	}
	if strings.EqualFold(newEmail, existing) {
		t.Fatalf("new account reused the existing alias %q", newEmail)
	}
	if !strings.Contains(newEmail, "-2@") {
		t.Fatalf("new alias = %q, want the next free index (-2@)", newEmail)
	}
}
