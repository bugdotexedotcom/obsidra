package agent

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"obsidra/account"
)

// TestVerifyFailureLeavesADurableEvent: transcripts redact account inputs/results
// and activity keeps only the call JSON, so a verify/email_check failure used to
// vanish. In the 3h run all 8 accounts stayed pending_verification with an empty
// verification_error and no way to see the provider failure.
func TestVerifyFailureLeavesADurableEvent(t *testing.T) {
	original := accountToolEventsFile
	accountToolEventsFile = filepath.Join(t.TempDir(), "events.jsonl")
	t.Cleanup(func() { accountToolEventsFile = original })

	vault := newFakeAccountVault(account.Account{
		ID: "a", Host: "target.example", Role: "viewer", Email: "a@example.test",
		Password: accountTestPassword, Provider: "mailtm", ProviderToken: accountTestToken,
		Status: "pending_verification",
	})
	mailbox := &fakeAccountMailbox{pollErr: errors.New("provider said: too many requests")}
	core := newAccountToolForTest(vault, mailbox, time.Now)

	res := callAccountTool(t, core, `{"action":"verify","id":"a"}`)
	if !res.IsError {
		t.Fatalf("verify with an unreadable mailbox succeeded: %q", res.Flatten())
	}
	events := readAccountToolEvents(t, accountToolEventsFile)
	found := false
	for _, e := range events {
		if e.Action == "verify" && e.AccountID == "a" && !e.OK && e.Error != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no durable verify-failure event; events=%+v", events)
	}
}
