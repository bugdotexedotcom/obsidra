package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	acperm "obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
	"obsidra/account"
)

func imapAliasAccount() account.Account {
	return account.Account{
		ID: "a", Host: "www.example.test", Role: "viewer",
		Email: "base+task1-user-1@wearehackerone.com", Provider: "imap",
		Password: accountTestPassword, ProviderToken: accountTestToken,
		Status: "pending_verification",
	}
}

// TestVerifyOnIMAPUsesLongerTimeout: alias forwarding adds latency, so an
// IMAP/forwarded verify must poll for 120s, not the provider inbox's 30s (task 467's
// first verify saw "verification mail could not be read" in that window).
func TestVerifyOnIMAPUsesLongerTimeout(t *testing.T) {
	vault := newFakeAccountVault(imapAliasAccount())
	mailbox := &fakeAccountMailbox{}
	core := newAccountToolForTest(vault, mailbox, time.Now)

	res := callAccountTool(t, core, `{"action":"verify","id":"a"}`)
	if res.IsError {
		t.Fatalf("bare IMAP verify failed: %q", res.Flatten())
	}
	if mailbox.lastRule.Timeout != 120*time.Second {
		t.Fatalf("IMAP poll timeout = %v, want 120s", mailbox.lastRule.Timeout)
	}

	res = callAccountTool(t, core, `{"action":"verify","id":"a","subject_contains":"verifiser"}`)
	if res.IsError {
		t.Fatalf("IMAP verify with a selector failed: %q", res.Flatten())
	}
	if mailbox.lastRule.SubjectContains != "verifiser" {
		t.Fatalf("selector did not reach the mailbox rule: %+v", mailbox.lastRule)
	}
}

// TestVerifyHostOnlyExplainsMissingID: task 467 called verify with host=www.finn.no
// and got "account id is required"; the message must say a host cannot select an
// account (verify takes the id from list/get).
func TestVerifyHostOnlyExplainsMissingID(t *testing.T) {
	vault := newFakeAccountVault(imapAliasAccount())
	core := newAccountToolForTest(vault, &fakeAccountMailbox{}, time.Now)
	res := callAccountTool(t, core, `{"action":"verify","host":"www.example.test"}`)
	if !res.IsError || !strings.Contains(strings.ToLower(res.Flatten()), "account id") {
		t.Fatalf("host-only verify = %q", res.Flatten())
	}
}

// TestMatchRuleTimeoutIsProviderAware: alias forwarding adds latency; a 30s window
// is why the first verify saw "verification mail could not be read".
func TestMatchRuleTimeoutIsProviderAware(t *testing.T) {
	rule, err := accountToolMatchRule(accountToolInput{Action: "verify", SubjectContains: "verifiser"}, imapAliasAccount(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if rule.Timeout != 120*time.Second {
		t.Fatalf("IMAP verify timeout = %v, want 120s", rule.Timeout)
	}
	mailtm := account.Account{Provider: "mailtm", Email: "a@example.test"}
	rule, err = accountToolMatchRule(accountToolInput{Action: "verify"}, mailtm, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if rule.Timeout != 30*time.Second {
		t.Fatalf("mailtm verify timeout = %v, want 30s", rule.Timeout)
	}
}

// TestWorkerGuidanceNamesSMSAndSelectors: the worker prompt must say that phone
// signups can use the directly-visible grizzly-sms tools, and that IMAP verify
// needs a selector.
func TestWorkerGuidanceNamesSMSAndSelectors(t *testing.T) {
	sys := workerSystem("127.0.0.1:8788", "", "/data", "/data/tasks/1/i2")
	for _, want := range []string{"grizzly-sms", "subject_contains", "request_number"} {
		if !strings.Contains(sys, want) {
			t.Fatalf("worker prompt is missing %q", want)
		}
	}
}

// TestVerifyLinkOnInScopeLoginHostIsAccepted: Vend/FINN accounts are registered on
// www.finn.no but the mail links to account.vend.no. That host is inside the task
// scope, so the link must be accepted even though it is not the account host.
func TestVerifyLinkOnInScopeLoginHostIsAccepted(t *testing.T) {
	build := func(scopeAllows func(int64, string) (bool, error)) actool.CoreTool {
		vault := newFakeAccountVault(account.Account{
			ID: "v", Host: "www.finn.no", Provider: "imap",
			Email: "x+task1-user-1@wearehackerone.com", Status: "pending_verification",
			Password: accountTestPassword, ProviderToken: accountTestToken,
		})
		mailbox := &fakeAccountMailbox{msg: account.Message{ID: "m", Text: "Confirm: https://account.vend.no/verify?token=abc"}}
		return newObsidraTestAccountTool(accountToolDependencies{
			loadVault: func() (accountVault, error) { return vault, nil },
			loadConfig: func() (account.Config, error) {
				return account.Config{Provider: "imap", IMAPPassword: accountTestPassword}, nil
			},
			mailboxFor:  func(account.Config) account.Mailbox { return mailbox },
			now:         time.Now,
			authorize:   func(context.Context, string, json.RawMessage) acperm.Decision { return acperm.Allowed() },
			scopeAllows: scopeAllows,
		})
	}
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 1, IntentID: 2})
	in := json.RawMessage(`{"action":"verify","id":"v","reveal":true,"link_regex":"https://account\\.vend\\.no/.*"}`)

	allowed := build(func(_ int64, host string) (bool, error) { return host == "account.vend.no", nil })
	res, err := allowed.Call(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("in-scope login-host link was refused: %q", res.Flatten())
	}

	denied := build(func(int64, string) (bool, error) { return false, nil })
	res, err = denied.Call(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "not on the account's host") {
		t.Fatalf("out-of-scope link = %q, want refusal", res.Flatten())
	}
}
