package agent

import (
	"strings"
	"testing"
	"time"

	"obsidra/account"
)

// TestWorkerPromptTeachesAccountProvisioning: the worker must be told that a real
// test account exists as a tool and when provisioning is the right move.
func TestWorkerPromptTeachesAccountProvisioning(t *testing.T) {
	sys := workerSystem("", "", "/data", "/work")
	for _, want := range []string{"Test accounts on demand", "obsidra_test_account", "cooldown", "retry-after"} {
		if !strings.Contains(strings.ToLower(sys), strings.ToLower(want)) {
			t.Fatalf("worker system prompt is missing %q", want)
		}
	}
}

// TestRegisterRetriesShortRateLimit: a provider rate limit with a short retry-after
// is waited out once instead of failing the registration deterministically.
func TestRegisterRetriesShortRateLimit(t *testing.T) {
	resetAccountRegistrationCoordinatorForTest()
	vault := newFakeAccountVault()
	mailbox := &fakeAccountMailbox{
		createErr:   &account.RateLimitError{Op: "create account", RetryAfter: time.Millisecond},
		createErrAt: 1,
		createIDs:   []string{"after-retry"},
	}
	coreTool := newAccountToolForTest(vault, mailbox, time.Now)

	result := callAccountTool(t, coreTool, `{"action":"register","host":"retry.example"}`)
	assertNoAccountSecrets(t, result)
	if result.IsError {
		t.Fatalf("register did not survive a short rate limit: %q", result.Flatten())
	}
	if mailbox.createCalls != 2 {
		t.Fatalf("CreateInbox calls = %d, want 2 (one rate-limited, one retry)", mailbox.createCalls)
	}
	if len(vault.accounts) != 1 {
		t.Fatalf("account saved after retry = %+v, want exactly one", vault.accounts)
	}
}
