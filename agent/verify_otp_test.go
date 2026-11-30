package agent

import (
	"strings"
	"testing"
	"time"

	"obsidra/account"
)

func otpAccount() account.Account {
	return account.Account{
		ID: "a", Host: "www.example.test", Provider: "imap",
		Email: "base+task1-user-1@wearehackerone.com", Status: "pending_verification",
		Password: accountTestPassword, ProviderToken: accountTestToken,
	}
}

// TestVerifySelectsOTPWhenMailCarriesSeveralNumbers: real verification mails also
// carry order/reference numbers, and safeOTPCandidate refuses as ambiguous when two
// distinct codes exist (task 467: "verification is ambiguous; refusing to select a
// value"). An otp_regex must select the right code.
func TestVerifySelectsOTPWhenMailCarriesSeveralNumbers(t *testing.T) {
	msg := account.Message{ID: "m", Text: "Order 123456 confirmed. Your verification code is 654321."}
	vault := newFakeAccountVault(otpAccount())
	mailbox := &fakeAccountMailbox{msg: msg}
	core := newAccountToolForTest(vault, mailbox, time.Now)

	res := callAccountTool(t, core, `{"action":"verify","id":"a","reveal":true}`)
	if !res.IsError || !strings.Contains(res.Flatten(), "otp_regex") {
		t.Fatalf("ambiguous OTP = %q, want an otp_regex hint", res.Flatten())
	}
	res = callAccountTool(t, core, `{"action":"verify","id":"a","reveal":true,"otp_regex":"^654321$"}`)
	if res.IsError {
		t.Fatalf("otp_regex verify failed: %q", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "654321") {
		t.Fatalf("selected code missing from result: %q", res.Flatten())
	}
}
