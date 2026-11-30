package account

import (
	"context"
	"time"
)

// Message is one mail message returned by a mailbox provider. It carries
// message content only; provider credentials never appear here.
type Message struct {
	ID      string
	To      []string
	From    string
	Subject string
	Date    time.Time
	Text    string
	HTML    string
}

// MatchRule selects which message Poll returns. The zero value of each field
// disables that filter; Timeout and PollInterval fall back to provider
// defaults when unset.
type MatchRule struct {
	To string
	// SubjectCarries is a substring the subject must contain. It exists for a relay that
	// rewrites To: to the destination mailbox and carries the original recipient only in
	// the subject — observed with Bugcrowd's forward-bot, where exact To: matching cannot
	// work at all. Callers using it leave To empty so the recipient filter is skipped.
	SubjectCarries string
	// FromDomain requires the sender address to end with "@"+FromDomain. Paired with
	// SubjectCarries, it keeps relay matching to the relay itself instead of any message
	// that merely mentions the alias in its subject.
	FromDomain      string
	SubjectContains string
	Since           time.Time
	LinkRegex       string
	Timeout         time.Duration
	PollInterval    time.Duration
}

// CheckResult reports the outcome of a provider self-check. Detail is
// operator-facing and must never contain credentials.
type CheckResult struct {
	Provider string
	OK       bool
	Detail   string
}

// Mailbox is the test-inbox provider contract. Implementations must never
// echo credentials (passwords, bearer tokens) into returned errors, results
// or logs.
type Mailbox interface {
	// CreateInbox provisions an inbox for account and returns the account
	// record with provider fields (Email, Password, Provider,
	// ProviderAccountID, ProviderToken) filled in for the caller to persist.
	CreateInbox(ctx context.Context, account Account) (Account, error)
	// Poll waits for a message matching match and returns it. It fails with
	// ErrPollTimeout when nothing matches within match.Timeout and with the
	// context's error when the caller cancels.
	Poll(ctx context.Context, account Account, match MatchRule) (Message, error)
	// EmailCheck creates and then deletes a disposable inbox to prove the
	// provider is usable. It retains no credentials: provider failures are
	// reported in CheckResult, the error return is reserved for local
	// configuration problems.
	EmailCheck(ctx context.Context) (CheckResult, error)
}
