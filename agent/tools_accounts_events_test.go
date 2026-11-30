package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obsidra/account"
)

func readAccountToolEvents(t *testing.T, path string) []accountToolEvent {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read event log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	out := make([]accountToolEvent, 0, len(lines))
	for _, line := range lines {
		var event accountToolEvent
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("decode event %q: %v", line, err)
		}
		out = append(out, event)
	}
	return out
}

// TestAccountToolProviderReasonClassification: mailbox failures are reduced to
// typed, secret-free reasons; arbitrary errors never echo their text.
func TestAccountToolProviderReasonClassification(t *testing.T) {
	rate := &account.RateLimitError{Op: "create account", RetryAfter: 5 * time.Second}
	if got := accountToolProviderReason(rate); !strings.Contains(got, "rate limited") || !strings.Contains(got, "5s") {
		t.Fatalf("rate limit reason = %q", got)
	}
	if got := accountToolProviderReason(&account.ProviderError{Op: "create account", StatusCode: 403}); !strings.Contains(got, "HTTP 403") {
		t.Fatalf("provider reason = %q", got)
	}
	malformed := &account.ProtocolError{Op: "list domains", Err: account.ErrProviderDecode}
	if got := accountToolProviderReason(malformed); !strings.Contains(got, "malformed") {
		t.Fatalf("decode reason = %q", got)
	}
	hostile := errors.New("provider failed with " + accountTestPassword + " " + accountTestToken)
	if got := accountToolProviderReason(hostile); got != "provider error" {
		t.Fatalf("arbitrary error reason = %q, want the generic reason", got)
	}
}

// TestRegisterFailureCarriesProviderReasonAndRecordsEvent: a mailbox rejection
// must reach the model with its real reason and leave a durable event.
func TestRegisterFailureCarriesProviderReasonAndRecordsEvent(t *testing.T) {
	resetAccountRegistrationCoordinatorForTest()
	original := accountToolEventsFile
	accountToolEventsFile = filepath.Join(t.TempDir(), "events.jsonl")
	t.Cleanup(func() { accountToolEventsFile = original })

	vault := newFakeAccountVault()
	mailbox := &fakeAccountMailbox{createErr: &account.RateLimitError{Op: "create account", RetryAfter: 5 * time.Second}}
	coreTool := newAccountToolForTest(vault, mailbox, time.Now)

	result := callAccountTool(t, coreTool, `{"action":"register","host":"target.example"}`)
	assertNoAccountSecrets(t, result)
	if !result.IsError || !strings.Contains(result.Flatten(), "rate limited") {
		t.Fatalf("register failure lost the provider reason: %q", result.Flatten())
	}
	events := readAccountToolEvents(t, accountToolEventsFile)
	if len(events) != 1 {
		t.Fatalf("events = %+v, want exactly one", events)
	}
	got := events[0]
	if got.Action != "register" || got.OK || got.Target != "target.example" || !strings.Contains(got.Error, "rate limited") {
		t.Fatalf("event = %+v", got)
	}
}

// TestRegisterSuccessRecordsEvent: a successful registration leaves an ok event
// with the saved account id and count, so "where did it go" has an answer.
func TestRegisterSuccessRecordsEvent(t *testing.T) {
	resetAccountRegistrationCoordinatorForTest()
	original := accountToolEventsFile
	accountToolEventsFile = filepath.Join(t.TempDir(), "events.jsonl")
	t.Cleanup(func() { accountToolEventsFile = original })

	vault := newFakeAccountVault()
	mailbox := &fakeAccountMailbox{createIDs: []string{"created-1"}}
	coreTool := newAccountToolForTest(vault, mailbox, time.Now)

	result := callAccountTool(t, coreTool, `{"action":"register","host":"target.example"}`)
	if result.IsError {
		t.Fatalf("register failed: %q", result.Flatten())
	}
	events := readAccountToolEvents(t, accountToolEventsFile)
	if len(events) != 1 {
		t.Fatalf("events = %+v, want exactly one", events)
	}
	got := events[0]
	if got.Action != "register" || !got.OK || got.AccountID != "created-1" || got.Count != 1 {
		t.Fatalf("event = %+v", got)
	}
}

// TestImportFailureCarriesVaultReasonAndRecordsEvent: import failures also keep
// their reason and leave a trace.
func TestImportFailureCarriesVaultReasonAndRecordsEvent(t *testing.T) {
	original := accountToolEventsFile
	accountToolEventsFile = filepath.Join(t.TempDir(), "events.jsonl")
	t.Cleanup(func() { accountToolEventsFile = original })

	vault := newFakeAccountVault()
	vault.err = errors.New("account: vault store: disk full " + accountTestPassword)
	mailbox := &fakeAccountMailbox{}
	coreTool := newAccountToolForTest(vault, mailbox, time.Now)

	result := callAccountTool(t, coreTool, `{"action":"import","host":"target.example","email":"qa@target.example","password":"`+accountTestPassword+`"}`)
	assertNoAccountSecrets(t, result)
	if !result.IsError || !strings.Contains(result.Flatten(), "account vault operation failed") {
		t.Fatalf("import failure lost the vault message: %q", result.Flatten())
	}
	events := readAccountToolEvents(t, accountToolEventsFile)
	if len(events) != 1 || events[0].Action != "import" || events[0].OK || events[0].Error != "account vault operation failed" {
		t.Fatalf("events = %+v", events)
	}
}
