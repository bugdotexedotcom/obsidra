package account

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestMailTMInvalidCreatedAtDoesNotRetainSecrets(t *testing.T) {
	payload := `{"hydra:member":[{"id":"bad-time","createdAt":"` + passwordCanary + "/" + tokenCanary + `","to":[{"address":"` + fxAddress + `"}]}]}`
	_, base := startTranscript(t, fx("GET", "/messages?page=1", 1, rawJSON("HTTP/1.1 200 OK", payload)))
	mailbox := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	_, err := mailbox.Poll(context.Background(), provisionedAccount(), MatchRule{To: fxAddress, Timeout: time.Second})
	var protocolErr *ProtocolError
	if !errors.As(err, &protocolErr) {
		t.Fatalf("invalid createdAt error = %v (%T), want ProtocolError", err, err)
	}
	var timeErr *time.ParseError
	if errors.As(err, &timeErr) {
		t.Fatalf("provider time.ParseError was retained: %#v", timeErr)
	}
	assertNoSecrets(t, errorSurfaces(err)...)
}

func TestMailTMPollHonorsRetryAfterWithoutExtendingTimeout(t *testing.T) {
	transcript, base := startTranscript(t,
		fx("GET", "/messages?page=1", 1, rawResponse("HTTP/1.1 429 Too Many Requests", [][2]string{{"Retry-After", "1"}}, `{}`)),
		fx("GET", "/messages?page=1", 0, fxListMixed),
		fx("GET", "/messages/m-good", 1, fxMessageGood),
	)
	mailbox := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	start := time.Now()
	message, err := mailbox.Poll(context.Background(), provisionedAccount(), MatchRule{
		To: fxAddress, Since: sinceFixture(), Timeout: 3 * time.Second, PollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Poll after Retry-After: %v", err)
	}
	elapsed := time.Since(start)
	if message.ID != "m-good" || elapsed < 900*time.Millisecond || elapsed > 3*time.Second {
		t.Fatalf("retry message=%q elapsed=%s, want success after at least 1s and within bounded timeout", message.ID, elapsed)
	}
	if got := len(transcript.requestsFor("GET", "/messages/m-good")); got != 1 {
		t.Fatalf("message fetches = %d, want exactly one after the rate limit", got)
	}

	_, boundedBase := startTranscript(t,
		fx("GET", "/messages?page=1", 0, rawResponse("HTTP/1.1 429 Too Many Requests", [][2]string{{"Retry-After", "2"}}, `{}`)),
	)
	boundedMailbox := NewMailTM(Config{Provider: "mailtm", MailTMBase: boundedBase}, nil)
	start = time.Now()
	_, err = boundedMailbox.Poll(context.Background(), provisionedAccount(), MatchRule{To: fxAddress, Timeout: 100 * time.Millisecond, PollInterval: time.Millisecond})
	if !errors.Is(err, ErrPollTimeout) || time.Since(start) > time.Second {
		t.Fatalf("Retry-After defeated the bounded poll timeout: elapsed=%s err=%v", time.Since(start), err)
	}
	assertNoSecrets(t, errorSurfaces(err)...)
}
