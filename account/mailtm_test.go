package account

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Raw HTTP transcript fixture harness.
//
// Fixtures are literal protocol captures: each step replays a verbatim raw
// HTTP response (status line, headers, body) over a hijacked connection when
// the request line matches. Nothing about the provider is mocked at the Go
// type level; the adapter under test speaks real HTTP against the transcript.
// ---------------------------------------------------------------------------

// fixtureStep is one transcript entry: the first `repeat` requests matching
// method+path receive the raw response verbatim. repeat <= 0 serves forever.
type fixtureStep struct {
	method string
	path   string
	repeat int
	raw    string
	left   int
}

func fx(method, path string, repeat int, raw string) *fixtureStep {
	left := repeat
	if repeat <= 0 {
		left = int(^uint(0) >> 1)
	}
	return &fixtureStep{method: method, path: path, repeat: repeat, raw: raw, left: left}
}

// rawResponse renders a raw HTTP/1.1 response. Head lines are separated with
// bare \n here and converted to CRLF on the wire; the body is replayed
// byte-for-byte, so malformed, hostile and truncated payloads stay literal.
func rawResponse(statusLine string, headers [][2]string, body string) string {
	var b strings.Builder
	b.WriteString(statusLine)
	b.WriteString("\n")
	for _, h := range headers {
		b.WriteString(h[0])
		b.WriteString(": ")
		b.WriteString(h[1])
		b.WriteString("\n")
	}
	b.WriteString("\n")
	b.WriteString(body)
	return b.String()
}

func rawJSON(statusLine, body string) string {
	return rawResponse(statusLine, [][2]string{{"Content-Type", "application/ld+json; charset=utf-8"}}, body)
}

type recordedRequest struct {
	method        string
	path          string
	authorization string
	contentType   string
	body          string
}

type transcriptServer struct {
	t     *testing.T
	mu    sync.Mutex
	steps []*fixtureStep
	reqs  []recordedRequest
}

func (s *transcriptServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		s.t.Errorf("transcript: read request body: %v", err)
		return
	}
	s.mu.Lock()
	s.reqs = append(s.reqs, recordedRequest{
		method:        r.Method,
		path:          r.URL.RequestURI(),
		authorization: r.Header.Get("Authorization"),
		contentType:   r.Header.Get("Content-Type"),
		body:          string(body),
	})
	var step *fixtureStep
	for _, st := range s.steps {
		if st.left > 0 && st.method == r.Method && st.path == r.URL.RequestURI() {
			st.left--
			step = st
			break
		}
	}
	s.mu.Unlock()
	if step == nil {
		s.t.Errorf("transcript: unexpected request %s %s", r.Method, r.URL.RequestURI())
		http.Error(w, "unexpected request", http.StatusInternalServerError)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		s.t.Errorf("transcript: response writer is not hijackable")
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		s.t.Errorf("transcript: hijack: %v", err)
		return
	}
	defer conn.Close()
	head, respBody, _ := strings.Cut(step.raw, "\n\n")
	head = strings.ReplaceAll(head, "\n", "\r\n")
	if _, err := buf.WriteString(head + "\r\n\r\n" + respBody); err != nil {
		s.t.Logf("transcript: write: %v", err)
		return
	}
	if err := buf.Flush(); err != nil {
		s.t.Logf("transcript: flush: %v", err)
	}
}

func (s *transcriptServer) requests() []recordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]recordedRequest(nil), s.reqs...)
}

func (s *transcriptServer) requestsFor(method, path string) []recordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []recordedRequest
	for _, r := range s.reqs {
		if r.method == method && r.path == path {
			out = append(out, r)
		}
	}
	return out
}

func startTranscript(t *testing.T, steps ...*fixtureStep) (*transcriptServer, string) {
	t.Helper()
	ts := &transcriptServer{t: t, steps: steps}
	srv := httptest.NewServer(ts)
	t.Cleanup(srv.Close)
	return ts, srv.URL
}

// ---------------------------------------------------------------------------
// Transcript fixtures: literal mail.tm protocol captures.
// ---------------------------------------------------------------------------

const (
	fxDomain  = "mailtm.fixture"
	fxAcctID  = "65f0a1b2c3d4e5f60718293a"
	fxAddress = "agent.red@mailtm.fixture"
	fxOther   = "agent.blue@mailtm.fixture"
)

var fxDomains = rawJSON("HTTP/1.1 200 OK", `{
  "hydra:member": [
    {
      "@id": "/domains/65f0a0000000000000000001",
      "@type": "Domain",
      "id": "65f0a0000000000000000001",
      "domain": "mailtm.fixture",
      "isActive": true,
      "isPrivate": false,
      "createdAt": "2026-11-01T00:00:00+00:00",
      "updatedAt": "2026-11-01T00:00:00+00:00"
    }
  ],
  "hydra:totalItems": 1,
  "hydra:view": {"@id": "/domains", "@type": "hydra:PartialCollectionView"}
}`)

var fxDomainsInactive = rawJSON("HTTP/1.1 200 OK", `{
  "hydra:member": [
    {
      "@id": "/domains/65f0a0000000000000000002",
      "@type": "Domain",
      "id": "65f0a0000000000000000002",
      "domain": "dead.mailtm.fixture",
      "isActive": false,
      "isPrivate": false,
      "createdAt": "2026-11-01T00:00:00+00:00",
      "updatedAt": "2026-11-01T00:00:00+00:00"
    }
  ],
  "hydra:totalItems": 1
}`)

var fxAccountCreated = rawJSON("HTTP/1.1 201 Created", `{
  "@context": "/contexts/Account",
  "@id": "/accounts/65f0a1b2c3d4e5f60718293a",
  "@type": "Account",
  "id": "65f0a1b2c3d4e5f60718293a",
  "address": "agent.red@mailtm.fixture",
  "quota": 40000000,
  "used": 0,
  "isDisabled": false,
  "isDeleted": false,
  "createdAt": "2026-11-18T10:00:00+00:00",
  "updatedAt": "2026-11-18T10:00:00+00:00"
}`)

var fxTokenOK = rawJSON("HTTP/1.1 200 OK", `{
  "@context": "/contexts/Token",
  "@id": "/token/65f0a1b2c3d4e5f60718293a",
  "@type": "Token",
  "id": "65f0a1b2c3d4e5f60718293a",
  "token": "`+tokenCanary+`"
}`)

var fxRateLimited = rawResponse("HTTP/1.1 429 Too Many Requests",
	[][2]string{{"Content-Type", "application/problem+json"}, {"Retry-After", "7"}},
	`{"type":"https://tools.ietf.org/html/rfc6585","title":"An error occurred","status":429,"detail":"Too many requests, please try again later."}`)

// fxTokenEchoesPassword is a hostile capture: the server echoes the submitted
// credentials back in its error body. The adapter must never copy response
// bodies into its errors.
var fxTokenEchoesPassword = rawJSON("HTTP/1.1 401 Unauthorized",
	`{"code":401,"message":"Invalid credentials submitted for agent.red@mailtm.fixture with password `+passwordCanary+`"}`)

// fxBearerEcho401 is a hostile capture echoing the bearer token.
var fxBearerEcho401 = rawJSON("HTTP/1.1 401 Unauthorized",
	`{"code":401,"message":"JWT Bearer `+tokenCanary+` is expired or revoked"}`)

// Message captures. Dates: m-old is before the test Since (10:05), m-other is
// addressed to another recipient, m-good is the only valid match.
var fxListMixed = rawJSON("HTTP/1.1 200 OK", `{
  "hydra:member": [
    {"@id":"/messages/m-other","@type":"Message","id":"m-other","accountId":"/accounts/65f0a1b2c3d4e5f60718293a","msgid":"<other@example.com>","from":{"address":"noreply@example.com","name":"No Reply"},"to":[{"address":"agent.blue@mailtm.fixture","name":""}],"subject":"Verify your account","intro":"intro","seen":false,"isDeleted":false,"hasAttachments":false,"size":1000,"downloadUrl":"/messages/m-other/download","createdAt":"2026-11-18T10:06:00+00:00","updatedAt":"2026-11-18T10:06:00+00:00"},
    {"@id":"/messages/m-good","@type":"Message","id":"m-good","accountId":"/accounts/65f0a1b2c3d4e5f60718293a","msgid":"<good@example.com>","from":{"address":"noreply@example.com","name":"No Reply"},"to":[{"address":"agent.red@mailtm.fixture","name":""}],"subject":"Verify your account","intro":"intro","seen":false,"isDeleted":false,"hasAttachments":false,"size":2048,"downloadUrl":"/messages/m-good/download","createdAt":"2026-11-18T10:07:00+00:00","updatedAt":"2026-11-18T10:07:00+00:00"},
    {"@id":"/messages/m-old","@type":"Message","id":"m-old","accountId":"/accounts/65f0a1b2c3d4e5f60718293a","msgid":"<old@example.com>","from":{"address":"noreply@example.com","name":"No Reply"},"to":[{"address":"agent.red@mailtm.fixture","name":""}],"subject":"Verify your account","intro":"intro","seen":false,"isDeleted":false,"hasAttachments":false,"size":900,"downloadUrl":"/messages/m-old/download","createdAt":"2026-11-18T10:00:00+00:00","updatedAt":"2026-11-18T10:00:00+00:00"}
  ],
  "hydra:totalItems": 3
}`)

var fxMessageGood = rawJSON("HTTP/1.1 200 OK", `{
  "@id": "/messages/m-good",
  "@type": "Message",
  "id": "m-good",
  "accountId": "/accounts/65f0a1b2c3d4e5f60718293a",
  "msgid": "<good@example.com>",
  "from": {"address": "noreply@example.com", "name": "No Reply"},
  "to": [{"address": "agent.red@mailtm.fixture", "name": ""}],
  "cc": [],
  "bcc": [],
  "subject": "Verify your account",
  "seen": false,
  "flagged": false,
  "isDeleted": false,
  "verifications": [],
  "retention": true,
  "retentionDate": "2026-11-19T10:07:00+00:00",
  "text": "Hello,\nconfirm at https://example.com/confirm?code=424242\n",
  "html": ["<html><body><a href=\"https://example.com/confirm?code=424242\">Confirm</a></body></html>"],
  "hasAttachments": false,
  "attachments": [],
  "size": 2048,
  "downloadUrl": "/messages/m-good/download",
  "createdAt": "2026-11-18T10:07:00+00:00",
  "updatedAt": "2026-11-18T10:07:00+00:00"
}`)

var fxListOnlyOther = rawJSON("HTTP/1.1 200 OK", `{
  "hydra:member": [
    {"@id":"/messages/m-other","@type":"Message","id":"m-other","accountId":"/accounts/65f0a1b2c3d4e5f60718293a","msgid":"<other@example.com>","from":{"address":"noreply@example.com","name":"No Reply"},"to":[{"address":"agent.blue@mailtm.fixture","name":""}],"subject":"Verify your account","intro":"intro","seen":false,"isDeleted":false,"hasAttachments":false,"size":1000,"downloadUrl":"/messages/m-other/download","createdAt":"2026-11-18T10:06:00+00:00","updatedAt":"2026-11-18T10:06:00+00:00"}
  ],
  "hydra:totalItems": 1
}`)

var fxListEmpty = rawJSON("HTTP/1.1 200 OK", `{"hydra:member": [], "hydra:totalItems": 0}`)

// m-b fails the link regex; m-c passes it. The duplicate m-b entries model
// double delivery inside one page.
var fxListBOnce = rawJSON("HTTP/1.1 200 OK", `{
  "hydra:member": [
    {"@id":"/messages/m-b","@type":"Message","id":"m-b","accountId":"/accounts/65f0a1b2c3d4e5f60718293a","msgid":"<b@example.com>","from":{"address":"noreply@example.com","name":"No Reply"},"to":[{"address":"agent.red@mailtm.fixture","name":""}],"subject":"Please verify","intro":"intro","seen":false,"isDeleted":false,"hasAttachments":false,"size":1000,"downloadUrl":"/messages/m-b/download","createdAt":"2026-11-18T10:07:00+00:00","updatedAt":"2026-11-18T10:07:00+00:00"}
  ],
  "hydra:totalItems": 1
}`)

var fxListBCDuplicate = rawJSON("HTTP/1.1 200 OK", `{
  "hydra:member": [
    {"@id":"/messages/m-b","@type":"Message","id":"m-b","accountId":"/accounts/65f0a1b2c3d4e5f60718293a","msgid":"<b@example.com>","from":{"address":"noreply@example.com","name":"No Reply"},"to":[{"address":"agent.red@mailtm.fixture","name":""}],"subject":"Please verify","intro":"intro","seen":false,"isDeleted":false,"hasAttachments":false,"size":1000,"downloadUrl":"/messages/m-b/download","createdAt":"2026-11-18T10:07:00+00:00","updatedAt":"2026-11-18T10:07:00+00:00"},
    {"@id":"/messages/m-b","@type":"Message","id":"m-b","accountId":"/accounts/65f0a1b2c3d4e5f60718293a","msgid":"<b@example.com>","from":{"address":"noreply@example.com","name":"No Reply"},"to":[{"address":"agent.red@mailtm.fixture","name":""}],"subject":"Please verify","intro":"intro","seen":false,"isDeleted":false,"hasAttachments":false,"size":1000,"downloadUrl":"/messages/m-b/download","createdAt":"2026-11-18T10:07:00+00:00","updatedAt":"2026-11-18T10:07:00+00:00"},
    {"@id":"/messages/m-x","@type":"Message","id":"m-x","accountId":"/accounts/65f0a1b2c3d4e5f60718293a","msgid":"<x@example.com>","from":{"address":"noreply@example.com","name":"No Reply"},"to":[{"address":"agent.red@mailtm.fixture","name":""}],"subject":"Your receipt","intro":"intro","seen":false,"isDeleted":false,"hasAttachments":false,"size":1000,"downloadUrl":"/messages/m-x/download","createdAt":"2026-11-18T10:07:30+00:00","updatedAt":"2026-11-18T10:07:30+00:00"},
    {"@id":"/messages/m-c","@type":"Message","id":"m-c","accountId":"/accounts/65f0a1b2c3d4e5f60718293a","msgid":"<c@example.com>","from":{"address":"noreply@example.com","name":"No Reply"},"to":[{"address":"agent.red@mailtm.fixture","name":""}],"subject":"Please verify","intro":"intro","seen":false,"isDeleted":false,"hasAttachments":false,"size":1000,"downloadUrl":"/messages/m-c/download","createdAt":"2026-11-18T10:08:00+00:00","updatedAt":"2026-11-18T10:08:00+00:00"}
  ],
  "hydra:totalItems": 4
}`)

var fxMessageB = rawJSON("HTTP/1.1 200 OK", `{
  "@id": "/messages/m-b", "@type": "Message", "id": "m-b",
  "accountId": "/accounts/65f0a1b2c3d4e5f60718293a", "msgid": "<b@example.com>",
  "from": {"address": "noreply@example.com", "name": "No Reply"},
  "to": [{"address": "agent.red@mailtm.fixture", "name": ""}],
  "subject": "Please verify", "seen": false, "isDeleted": false,
  "text": "see https://example.com/unrelated for details",
  "html": ["<html><body><a href=\"https://example.com/unrelated\">details</a></body></html>"],
  "hasAttachments": false, "attachments": [], "size": 1000,
  "createdAt": "2026-11-18T10:07:00+00:00", "updatedAt": "2026-11-18T10:07:00+00:00"
}`)

var fxMessageC = rawJSON("HTTP/1.1 200 OK", `{
  "@id": "/messages/m-c", "@type": "Message", "id": "m-c",
  "accountId": "/accounts/65f0a1b2c3d4e5f60718293a", "msgid": "<c@example.com>",
  "from": {"address": "noreply@example.com", "name": "No Reply"},
  "to": [{"address": "agent.red@mailtm.fixture", "name": ""}],
  "subject": "Please verify", "seen": false, "isDeleted": false,
  "text": "confirm at https://example.com/confirm?code=777",
  "html": [],
  "hasAttachments": false, "attachments": [], "size": 1000,
  "createdAt": "2026-11-18T10:08:00+00:00", "updatedAt": "2026-11-18T10:08:00+00:00"
}`)

// fxMessageTruncated declares a body far longer than what is actually sent;
// the connection then closes, so the client must observe a hard read error.
var fxMessageTruncated = rawResponse("HTTP/1.1 200 OK",
	[][2]string{{"Content-Type", "application/ld+json; charset=utf-8"}, {"Content-Length", "999"}},
	`{"id":"m-good","subject":"Verify`)

var fxMalformed = rawJSON("HTTP/1.1 200 OK", `{"hydra:member": [ {not json at all`)

var fxRedirect = rawResponse("HTTP/1.1 302 Found",
	[][2]string{{"Location", "https://evil.example/harvest"}, {"Content-Length", "0"}}, "")

var fxDeleted = rawResponse("HTTP/1.1 204 No Content",
	[][2]string{{"Content-Length", "0"}}, "")

var fxDeleteFailed = rawJSON("HTTP/1.1 500 Internal Server Error",
	`{"code":500,"message":"cannot delete account now"}`)

var fxCreateFailed = rawJSON("HTTP/1.1 500 Internal Server Error",
	`{"code":500,"message":"boom"}`)

var fxTokenUnauthorized = rawJSON("HTTP/1.1 401 Unauthorized",
	`{"code":401,"message":"Invalid credentials."}`)

func provisionedAccount() Account {
	return Account{
		ID:                "acct-1",
		Host:              "example.com",
		Role:              "buyer",
		Email:             fxAddress,
		Password:          passwordCanary,
		Provider:          "mailtm",
		ProviderAccountID: fxAcctID,
		ProviderToken:     tokenCanary,
	}
}

func sinceFixture() time.Time {
	return time.Date(2026, 11, 18, 10, 5, 0, 0, time.UTC)
}

func assertNoSecrets(t *testing.T, surfaces ...string) {
	t.Helper()
	for _, s := range surfaces {
		if strings.Contains(s, passwordCanary) {
			t.Fatalf("password canary leaked into surface: %q", s)
		}
		if strings.Contains(s, tokenCanary) {
			t.Fatalf("token canary leaked into surface: %q", s)
		}
	}
}

func errorSurfaces(err error) []string {
	out := []string{
		err.Error(),
		fmt.Sprintf("%v", err),
		fmt.Sprintf("%+v", err),
		fmt.Sprintf("%#v", err),
	}
	if j, jerr := json.Marshal(err); jerr == nil {
		out = append(out, string(j))
	}
	return out
}

// ---------------------------------------------------------------------------
// CreateInbox
// ---------------------------------------------------------------------------

func TestMailTMCreateInboxTranscript(t *testing.T) {
	ts, base := startTranscript(t,
		fx("GET", "/domains", 1, fxDomains),
		fx("POST", "/accounts", 1, fxAccountCreated),
		fx("POST", "/token", 1, fxTokenOK),
	)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	var _ Mailbox = mb

	in := Account{ID: "acct-1", Host: "example.com", Role: "buyer", Email: fxAddress, Password: passwordCanary}
	out, err := mb.CreateInbox(context.Background(), in)
	if err != nil {
		t.Fatalf("CreateInbox: %v", err)
	}
	if out.Email != fxAddress {
		t.Errorf("Email = %q, want %q", out.Email, fxAddress)
	}
	if out.Password != passwordCanary {
		t.Errorf("Password = %q, want the submitted canary", out.Password)
	}
	if out.Provider != "mailtm" {
		t.Errorf("Provider = %q, want mailtm", out.Provider)
	}
	if out.ProviderAccountID != fxAcctID {
		t.Errorf("ProviderAccountID = %q, want %q", out.ProviderAccountID, fxAcctID)
	}
	if out.ProviderToken != tokenCanary {
		t.Errorf("ProviderToken = %q, want transcript token", out.ProviderToken)
	}
	if out.ID != "acct-1" || out.Host != "example.com" || out.Role != "buyer" {
		t.Errorf("caller fields not preserved: %+v", out.Public())
	}

	// Request shape: exact order, JSON bodies, and no Authorization header
	// anywhere on the provisioning path (the token does not exist yet).
	reqs := ts.requests()
	if len(reqs) != 3 {
		t.Fatalf("recorded %d requests, want 3", len(reqs))
	}
	wantOrder := [][2]string{{"GET", "/domains"}, {"POST", "/accounts"}, {"POST", "/token"}}
	for i, w := range wantOrder {
		if reqs[i].method != w[0] || reqs[i].path != w[1] {
			t.Fatalf("request %d = %s %s, want %s %s", i, reqs[i].method, reqs[i].path, w[0], w[1])
		}
		if reqs[i].authorization != "" {
			t.Errorf("request %d carried Authorization %q on the provisioning path", i, reqs[i].authorization)
		}
	}
	for _, i := range []int{1, 2} {
		if reqs[i].contentType != "application/json" {
			t.Errorf("request %d Content-Type = %q, want application/json", i, reqs[i].contentType)
		}
		var body map[string]string
		if err := json.Unmarshal([]byte(reqs[i].body), &body); err != nil {
			t.Fatalf("request %d body not JSON: %v", i, err)
		}
		if body["address"] != fxAddress || body["password"] != passwordCanary {
			t.Errorf("request %d body = %v, want address+password canary", i, body)
		}
	}

	// The returned record is a secret carrier for the vault, but every
	// display surface of it must stay redacted.
	j, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal account: %v", err)
	}
	assertNoSecrets(t, string(j), out.String(), out.GoString(), fmt.Sprintf("%v", out), fmt.Sprintf("%#v", out))

	// Token persistence into the account record: a real Vault round-trip
	// must keep the provider token retrievable by explicit Reveal only.
	v := NewVault(filepath.Join(t.TempDir(), "test_accounts.json"))
	if err := v.Save(out); err != nil {
		t.Fatalf("vault save: %v", err)
	}
	revealed, err := v.Reveal(out.ID)
	if err != nil {
		t.Fatalf("vault reveal: %v", err)
	}
	if revealed.ProviderToken != tokenCanary {
		t.Errorf("vault round-trip lost the provider token")
	}
	listed, err := v.List()
	if err != nil {
		t.Fatalf("vault list: %v", err)
	}
	lj, _ := json.Marshal(listed)
	assertNoSecrets(t, string(lj))
}

func TestMailTMCreateInboxUsesConfiguredDomain(t *testing.T) {
	ts, base := startTranscript(t,
		fx("POST", "/accounts", 1, fxAccountCreated),
		fx("POST", "/token", 1, fxTokenOK),
	)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base, MailTMDomain: fxDomain}, nil)
	out, err := mb.CreateInbox(context.Background(), Account{ID: "acct-1"})
	if err != nil {
		t.Fatalf("CreateInbox: %v", err)
	}
	if !strings.HasSuffix(out.Email, "@"+fxDomain) {
		t.Errorf("Email = %q, want suffix @%s", out.Email, fxDomain)
	}
	if got := ts.requestsFor("GET", "/domains"); len(got) != 0 {
		t.Errorf("configured domain should skip /domains, got %d calls", len(got))
	}
}

func TestMailTMCreateInboxGeneratesCredentials(t *testing.T) {
	ts, base := startTranscript(t,
		fx("GET", "/domains", 1, fxDomains),
		fx("POST", "/accounts", 1, fxAccountCreated),
		fx("POST", "/token", 1, fxTokenOK),
	)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	out, err := mb.CreateInbox(context.Background(), Account{ID: "acct-1"})
	if err != nil {
		t.Fatalf("CreateInbox: %v", err)
	}
	if out.Password == "" || len(out.Password) < 16 {
		t.Errorf("generated password too weak: len %d", len(out.Password))
	}
	if !strings.HasSuffix(out.Email, "@"+fxDomain) {
		t.Errorf("generated Email = %q, want suffix @%s", out.Email, fxDomain)
	}
	reqs := ts.requestsFor("POST", "/accounts")
	if len(reqs) != 1 {
		t.Fatalf("create calls = %d, want 1", len(reqs))
	}
	var body map[string]string
	if err := json.Unmarshal([]byte(reqs[0].body), &body); err != nil {
		t.Fatalf("body not JSON: %v", err)
	}
	if body["password"] != out.Password || body["address"] != out.Email {
		t.Errorf("returned credentials diverge from what was sent to the provider")
	}
}

func TestMailTMCreateInboxNoActiveDomain(t *testing.T) {
	_, base := startTranscript(t, fx("GET", "/domains", 1, fxDomainsInactive))
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	_, err := mb.CreateInbox(context.Background(), Account{ID: "acct-1"})
	if !errors.Is(err, ErrNoDomain) {
		t.Fatalf("err = %v, want ErrNoDomain", err)
	}
	assertNoSecrets(t, errorSurfaces(err)...)
}

func TestMailTMCreateInboxRateLimited(t *testing.T) {
	_, base := startTranscript(t,
		fx("GET", "/domains", 1, fxDomains),
		fx("POST", "/accounts", 1, fxRateLimited),
	)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	_, err := mb.CreateInbox(context.Background(), Account{ID: "acct-1", Email: fxAddress, Password: passwordCanary})
	var rl *RateLimitError
	if !errors.As(err, &rl) {
		t.Fatalf("err = %v (%T), want *RateLimitError", err, err)
	}
	if rl.RetryAfter != 7*time.Second {
		t.Errorf("RetryAfter = %s, want 7s", rl.RetryAfter)
	}
	assertNoSecrets(t, errorSurfaces(err)...)
}

func TestMailTMCreateInboxServerErrorDoesNotEchoPassword(t *testing.T) {
	_, base := startTranscript(t,
		fx("GET", "/domains", 1, fxDomains),
		fx("POST", "/accounts", 1, fxAccountCreated),
		fx("POST", "/token", 1, fxTokenEchoesPassword),
	)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	_, err := mb.CreateInbox(context.Background(), Account{ID: "acct-1", Email: fxAddress, Password: passwordCanary})
	var pe *ProviderError
	if !errors.As(err, &pe) {
		t.Fatalf("err = %v (%T), want *ProviderError", err, err)
	}
	if pe.StatusCode != 401 {
		t.Errorf("StatusCode = %d, want 401", pe.StatusCode)
	}
	assertNoSecrets(t, errorSurfaces(err)...)
}

func TestMailTMCreateInboxMalformedJSON(t *testing.T) {
	// Malformed JSON at the domains step.
	_, base := startTranscript(t, fx("GET", "/domains", 1, fxMalformed))
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	_, err := mb.CreateInbox(context.Background(), Account{ID: "acct-1", Email: fxAddress, Password: passwordCanary})
	var perr *ProtocolError
	if !errors.As(err, &perr) {
		t.Fatalf("domains: err = %v (%T), want *ProtocolError", err, err)
	}
	assertNoSecrets(t, errorSurfaces(err)...)

	// Malformed JSON at the token step, after the inbox already exists.
	_, base2 := startTranscript(t,
		fx("GET", "/domains", 1, fxDomains),
		fx("POST", "/accounts", 1, fxAccountCreated),
		fx("POST", "/token", 1, fxMalformed),
	)
	mb2 := NewMailTM(Config{Provider: "mailtm", MailTMBase: base2}, nil)
	_, err2 := mb2.CreateInbox(context.Background(), Account{ID: "acct-1", Email: fxAddress, Password: passwordCanary})
	if !errors.As(err2, &perr) {
		t.Fatalf("token: err = %v (%T), want *ProtocolError", err2, err2)
	}
	assertNoSecrets(t, errorSurfaces(err2)...)
}

func TestMailTMCreateInboxRedirectNotFollowed(t *testing.T) {
	ts, base := startTranscript(t,
		fx("GET", "/domains", 1, fxDomains),
		fx("POST", "/accounts", 1, fxRedirect),
	)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	_, err := mb.CreateInbox(context.Background(), Account{ID: "acct-1", Email: fxAddress, Password: passwordCanary})
	var pe *ProviderError
	if !errors.As(err, &pe) {
		t.Fatalf("err = %v (%T), want *ProviderError for the 302", err, err)
	}
	if pe.StatusCode != 302 {
		t.Errorf("StatusCode = %d, want 302 surfaced, not followed", pe.StatusCode)
	}
	if got := len(ts.requests()); got != 2 {
		t.Errorf("recorded %d requests, want exactly 2 (no redirect target contacted)", got)
	}
}

func TestMailTMCreateInboxResponseTooLarge(t *testing.T) {
	huge := rawJSON("HTTP/1.1 200 OK", `{"hydra:member": [`+strings.Repeat("A", 5<<20)+`]}`)
	_, base := startTranscript(t, fx("GET", "/domains", 1, huge))
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	_, err := mb.CreateInbox(context.Background(), Account{ID: "acct-1"})
	var perr *ProtocolError
	if !errors.As(err, &perr) {
		t.Fatalf("err = %v (%T), want *ProtocolError", err, err)
	}
	if !strings.Contains(err.Error(), "too large") {
		t.Errorf("err = %v, want a bounded-response explanation", err)
	}
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMailTMDefaultBaseURL(t *testing.T) {
	var gotHost string
	client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		gotHost = r.URL.Host
		return &http.Response{
			StatusCode: 429,
			Status:     "429 Too Many Requests",
			Header:     http.Header{"Retry-After": {"0"}},
			Body:       io.NopCloser(strings.NewReader(`{"message":"slow down"}`)),
			Request:    r,
		}, nil
	})}
	mb := NewMailTM(Config{Provider: "mailtm"}, client)
	_, err := mb.CreateInbox(context.Background(), Account{ID: "acct-1"})
	var rl *RateLimitError
	if !errors.As(err, &rl) {
		t.Fatalf("err = %v, want *RateLimitError", err)
	}
	if gotHost != "api.mail.tm" {
		t.Errorf("default base host = %q, want api.mail.tm", gotHost)
	}
}

// ---------------------------------------------------------------------------
// Poll
// ---------------------------------------------------------------------------

func TestMailTMPollSelectsExactRecipientAndNewEnough(t *testing.T) {
	ts, base := startTranscript(t,
		fx("GET", "/messages?page=1", 0, fxListMixed),
		fx("GET", "/messages/m-good", 1, fxMessageGood),
	)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	msg, err := mb.Poll(context.Background(), provisionedAccount(), MatchRule{
		To:              fxAddress,
		SubjectContains: "Verify",
		Since:           sinceFixture(),
		Timeout:         2 * time.Second,
		PollInterval:    5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if msg.ID != "m-good" {
		t.Errorf("ID = %q, want m-good", msg.ID)
	}
	if msg.From != "noreply@example.com" {
		t.Errorf("From = %q", msg.From)
	}
	if len(msg.To) != 1 || msg.To[0] != fxAddress {
		t.Errorf("To = %v, want [%s]", msg.To, fxAddress)
	}
	if msg.Subject != "Verify your account" {
		t.Errorf("Subject = %q", msg.Subject)
	}
	wantDate := time.Date(2026, 11, 18, 10, 7, 0, 0, time.UTC)
	if !msg.Date.Equal(wantDate) {
		t.Errorf("Date = %s, want %s", msg.Date, wantDate)
	}
	if !strings.Contains(msg.Text, "confirm?code=424242") {
		t.Errorf("Text = %q, want the confirm link", msg.Text)
	}
	if !strings.Contains(msg.HTML, "<a href=\"https://example.com/confirm?code=424242\">") {
		t.Errorf("HTML = %q, want the confirm anchor", msg.HTML)
	}

	// The wrong-recipient and too-old messages must never be fetched.
	if got := ts.requestsFor("GET", "/messages/m-other"); len(got) != 0 {
		t.Errorf("fetched wrong-recipient message %d times", len(got))
	}
	if got := ts.requestsFor("GET", "/messages/m-old"); len(got) != 0 {
		t.Errorf("fetched too-old message %d times", len(got))
	}
	// Bearer token rides authenticated calls only.
	for _, r := range append(ts.requestsFor("GET", "/messages?page=1"), ts.requestsFor("GET", "/messages/m-good")...) {
		if r.authorization != "Bearer "+tokenCanary {
			t.Errorf("%s %s Authorization = %q, want Bearer token", r.method, r.path, r.authorization)
		}
	}
}

func TestMailTMPollDefaultsToAccountEmail(t *testing.T) {
	_, base := startTranscript(t,
		fx("GET", "/messages?page=1", 0, fxListMixed),
		fx("GET", "/messages/m-good", 1, fxMessageGood),
	)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	msg, err := mb.Poll(context.Background(), provisionedAccount(), MatchRule{
		Since:        sinceFixture(),
		Timeout:      2 * time.Second,
		PollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if msg.ID != "m-good" {
		t.Errorf("ID = %q, want m-good (empty MatchRule.To must fall back to the account address)", msg.ID)
	}
}

func TestMailTMPollAppliesSubjectAndLinkFilters(t *testing.T) {
	ts, base := startTranscript(t,
		fx("GET", "/messages?page=1", 1, fxListBOnce),
		fx("GET", "/messages?page=1", 0, fxListBCDuplicate),
		fx("GET", "/messages/m-b", 1, fxMessageB),
		fx("GET", "/messages/m-c", 1, fxMessageC),
	)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	msg, err := mb.Poll(context.Background(), provisionedAccount(), MatchRule{
		To:              fxAddress,
		SubjectContains: "verify",
		Since:           sinceFixture(),
		LinkRegex:       `confirm\?code=[0-9]+`,
		Timeout:         2 * time.Second,
		PollInterval:    5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if msg.ID != "m-c" {
		t.Errorf("ID = %q, want m-c (m-b fails the link regex)", msg.ID)
	}
	// m-b was rejected once; its duplicate list entries and its reappearance
	// in the next page must not trigger another fetch.
	if got := ts.requestsFor("GET", "/messages/m-b"); len(got) != 1 {
		t.Errorf("fetched m-b %d times, want exactly 1 (duplicate delivery must dedupe)", len(got))
	}
	if got := ts.requestsFor("GET", "/messages/m-x"); len(got) != 0 {
		t.Errorf("fetched subject-mismatched m-x %d times, want 0", len(got))
	}
}

func TestMailTMPollInvalidLinkRegex(t *testing.T) {
	ts, base := startTranscript(t)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	_, err := mb.Poll(context.Background(), provisionedAccount(), MatchRule{
		To: fxAddress, LinkRegex: "([a-z", Timeout: time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "link regex") {
		t.Fatalf("err = %v, want an invalid link regex error", err)
	}
	if got := len(ts.requests()); got != 0 {
		t.Errorf("invalid regex must fail before any network call, got %d requests", got)
	}
}

func TestMailTMPollRequiresProvisionedToken(t *testing.T) {
	ts, base := startTranscript(t)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	bare := provisionedAccount()
	bare.ProviderToken = ""
	_, err := mb.Poll(context.Background(), bare, MatchRule{To: fxAddress, Timeout: time.Second})
	if !errors.Is(err, ErrInboxNotCreated) {
		t.Fatalf("err = %v, want ErrInboxNotCreated", err)
	}
	if got := len(ts.requests()); got != 0 {
		t.Errorf("no network call expected without a token, got %d", got)
	}
}

func TestMailTMPollTimesOutWithoutMatch(t *testing.T) {
	ts, base := startTranscript(t, fx("GET", "/messages?page=1", 0, fxListOnlyOther))
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	start := time.Now()
	_, err := mb.Poll(context.Background(), provisionedAccount(), MatchRule{
		To: fxAddress, Since: sinceFixture(),
		Timeout: 300 * time.Millisecond, PollInterval: 10 * time.Millisecond,
	})
	if !errors.Is(err, ErrPollTimeout) {
		t.Fatalf("err = %v, want ErrPollTimeout", err)
	}
	elapsed := time.Since(start)
	if elapsed < 250*time.Millisecond {
		t.Errorf("returned after %s, before the 300ms timeout", elapsed)
	}
	if elapsed > 5*time.Second {
		t.Errorf("returned after %s, long past the 300ms timeout", elapsed)
	}
	if got := len(ts.requestsFor("GET", "/messages?page=1")); got < 3 {
		t.Errorf("only %d list calls in 300ms with a 10ms interval; poll is not looping", got)
	}
	assertNoSecrets(t, errorSurfaces(err)...)
}

func TestMailTMPollContextCancellation(t *testing.T) {
	_, base := startTranscript(t, fx("GET", "/messages?page=1", 0, fxListEmpty))
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(60*time.Millisecond, cancel)
	_, err := mb.Poll(ctx, provisionedAccount(), MatchRule{
		To: fxAddress, Timeout: 30 * time.Second, PollInterval: 10 * time.Millisecond,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if errors.Is(err, ErrPollTimeout) {
		t.Errorf("external cancellation must not be reported as a poll timeout")
	}
}

func TestMailTMPollRetriesAfterRateLimit(t *testing.T) {
	_, base := startTranscript(t,
		// This test covers transient retry state, not header delay scheduling.
		fx("GET", "/messages?page=1", 1, rawResponse("HTTP/1.1 429 Too Many Requests", [][2]string{{"Retry-After", "0"}}, `{}`)),
		fx("GET", "/messages?page=1", 0, fxListMixed),
		fx("GET", "/messages/m-good", 1, fxMessageGood),
	)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	msg, err := mb.Poll(context.Background(), provisionedAccount(), MatchRule{
		To: fxAddress, Since: sinceFixture(),
		Timeout: 2 * time.Second, PollInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if msg.ID != "m-good" {
		t.Errorf("ID = %q, want m-good after a transient 429", msg.ID)
	}
}

func TestMailTMPollTruncatedMessageFailsClosed(t *testing.T) {
	_, base := startTranscript(t,
		fx("GET", "/messages?page=1", 0, fxListMixed),
		fx("GET", "/messages/m-good", 0, fxMessageTruncated),
	)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	_, err := mb.Poll(context.Background(), provisionedAccount(), MatchRule{
		To: fxAddress, Since: sinceFixture(),
		Timeout: 2 * time.Second, PollInterval: 5 * time.Millisecond,
	})
	var perr *ProtocolError
	if !errors.As(err, &perr) {
		t.Fatalf("err = %v (%T), want *ProtocolError", err, err)
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("err = %v, want the truncation (unexpected EOF) wrapped", err)
	}
	if errors.Is(err, ErrPollTimeout) {
		t.Errorf("a truncated response is a hard failure, not a poll timeout")
	}
	assertNoSecrets(t, errorSurfaces(err)...)
}

func TestMailTMPollErrorDoesNotEchoBearerToken(t *testing.T) {
	_, base := startTranscript(t, fx("GET", "/messages?page=1", 1, fxBearerEcho401))
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	_, err := mb.Poll(context.Background(), provisionedAccount(), MatchRule{
		To: fxAddress, Timeout: 2 * time.Second, PollInterval: 5 * time.Millisecond,
	})
	var pe *ProviderError
	if !errors.As(err, &pe) {
		t.Fatalf("err = %v (%T), want *ProviderError", err, err)
	}
	if errors.Is(err, ErrPollTimeout) {
		t.Errorf("a 401 is a hard failure, not a poll timeout")
	}
	assertNoSecrets(t, errorSurfaces(err)...)
}

// ---------------------------------------------------------------------------
// EmailCheck
// ---------------------------------------------------------------------------

func TestMailTMEmailCheckCreatesAndDeletesDisposableInbox(t *testing.T) {
	ts, base := startTranscript(t,
		fx("GET", "/domains", 1, fxDomains),
		fx("POST", "/accounts", 1, fxAccountCreated),
		fx("POST", "/token", 1, fxTokenOK),
		fx("DELETE", "/accounts/"+fxAcctID, 1, fxDeleted),
	)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	res, err := mb.EmailCheck(context.Background())
	if err != nil {
		t.Fatalf("EmailCheck: %v", err)
	}
	if res.Provider != "mailtm" {
		t.Errorf("Provider = %q, want mailtm", res.Provider)
	}
	if !res.OK {
		t.Errorf("OK = false, Detail = %q", res.Detail)
	}
	if !strings.Contains(res.Detail, fxAcctID) {
		t.Errorf("Detail = %q, want it to name the disposable inbox id", res.Detail)
	}

	del := ts.requestsFor("DELETE", "/accounts/"+fxAcctID)
	if len(del) != 1 {
		t.Fatalf("DELETE calls = %d, want 1 (the disposable inbox must be deleted)", len(del))
	}
	if del[0].authorization != "Bearer "+tokenCanary {
		t.Errorf("DELETE Authorization = %q, want Bearer token", del[0].authorization)
	}

	// Nothing the check retains may carry credentials: the generated
	// password is recoverable only from the recorded request, and it (like
	// the token) must be absent from every CheckResult surface.
	reqs := ts.requestsFor("POST", "/accounts")
	if len(reqs) != 1 {
		t.Fatalf("create calls = %d, want 1", len(reqs))
	}
	var body map[string]string
	if err := json.Unmarshal([]byte(reqs[0].body), &body); err != nil {
		t.Fatalf("body not JSON: %v", err)
	}
	genPassword := body["password"]
	if genPassword == "" {
		t.Fatalf("check did not generate a password")
	}
	rj, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	assertNoSecrets(t, res.Detail, res.Provider, string(rj), fmt.Sprintf("%v", res), fmt.Sprintf("%#v", res))
	if strings.Contains(string(rj), genPassword) || strings.Contains(res.Detail, genPassword) {
		t.Fatalf("generated password retained in CheckResult")
	}
}

func TestMailTMEmailCheckReportsCreateFailure(t *testing.T) {
	ts, base := startTranscript(t,
		fx("GET", "/domains", 1, fxDomains),
		fx("POST", "/accounts", 1, fxCreateFailed),
	)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	res, err := mb.EmailCheck(context.Background())
	if err != nil {
		t.Fatalf("provider failures belong in CheckResult, not the error return: %v", err)
	}
	if res.OK {
		t.Errorf("OK = true after a failed create")
	}
	if !strings.Contains(res.Detail, "create") {
		t.Errorf("Detail = %q, want it to name the failed stage", res.Detail)
	}
	if got := len(ts.requestsFor("DELETE", "/accounts/"+fxAcctID)); got != 0 {
		t.Errorf("nothing was created; %d DELETE calls is wrong", got)
	}
	rj, _ := json.Marshal(res)
	assertNoSecrets(t, res.Detail, string(rj))
}

func TestMailTMEmailCheckReportsTokenFailure(t *testing.T) {
	ts, base := startTranscript(t,
		fx("GET", "/domains", 1, fxDomains),
		fx("POST", "/accounts", 1, fxAccountCreated),
		fx("POST", "/token", 1, fxTokenUnauthorized),
	)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	res, err := mb.EmailCheck(context.Background())
	if err != nil {
		t.Fatalf("provider failures belong in CheckResult, not the error return: %v", err)
	}
	if res.OK {
		t.Errorf("OK = true after a failed token login")
	}
	if !strings.Contains(res.Detail, "token") {
		t.Errorf("Detail = %q, want it to name the token stage", res.Detail)
	}
	if got := len(ts.requestsFor("DELETE", "/accounts/"+fxAcctID)); got != 0 {
		t.Errorf("without a token no deletion is possible; got %d DELETE calls", got)
	}
	rj, _ := json.Marshal(res)
	assertNoSecrets(t, res.Detail, string(rj))
}

func TestMailTMEmailCheckReportsDeleteFailure(t *testing.T) {
	_, base := startTranscript(t,
		fx("GET", "/domains", 1, fxDomains),
		fx("POST", "/accounts", 1, fxAccountCreated),
		fx("POST", "/token", 1, fxTokenOK),
		fx("DELETE", "/accounts/"+fxAcctID, 1, fxDeleteFailed),
	)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	res, err := mb.EmailCheck(context.Background())
	if err != nil {
		t.Fatalf("provider failures belong in CheckResult, not the error return: %v", err)
	}
	if res.OK {
		t.Errorf("OK = true after a failed delete")
	}
	if !strings.Contains(res.Detail, "delete") {
		t.Errorf("Detail = %q, want it to name the delete stage", res.Detail)
	}
	rj, _ := json.Marshal(res)
	assertNoSecrets(t, res.Detail, string(rj))
}

func TestMailTMEmailCheckInvalidBaseURL(t *testing.T) {
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: "://bogus-url"}, nil)
	_, err := mb.EmailCheck(context.Background())
	if err == nil {
		t.Fatalf("a locally invalid base URL is a configuration error, want non-nil error")
	}
	assertNoSecrets(t, errorSurfaces(err)...)
}

type integrationVault struct {
	*Vault
	revealCalls int
}

func (v *integrationVault) Reveal(id string) (Account, error) {
	v.revealCalls++
	return v.Vault.Reveal(id)
}

func TestMailTMIntegration(t *testing.T) {
	ts, base := startTranscript(t,
		fx("POST", "/accounts", 1, fxAccountCreated),
		fx("POST", "/token", 1, fxTokenOK),
		fx("GET", "/messages?page=1", 0, verifyChainListRaw()),
		fx("GET", "/messages/m-v-new", 1, verifyChainMessageRaw("m-v-new", "newtoken11")),
	)
	for _, key := range []string{
		envProvider, envMailTMBase, envMailTMDomain,
		envIMAPHost, envIMAPPort, envIMAPUser, envIMAPPassword, envIMAPTLS,
	} {
		t.Setenv(key, "")
	}
	configPath := writeEnvFile(t,
		"OBSIDRA_TEST_EMAIL_PROVIDER=mailtm\n"+
			"OBSIDRA_MAILTM_BASE="+base+"\n"+
			"OBSIDRA_MAILTM_DOMAIN="+fxDomain+"\n",
	)
	cfg, err := LoadConfig(configPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Provider != "mailtm" || cfg.MailTMBase != base || cfg.MailTMDomain != fxDomain {
		t.Fatalf("mail.tm config = %+v, want provider, fake base, and fixture domain", cfg)
	}

	stored := Account{
		ID: "mailtm-integration", Host: "secure.example.com", Role: "buyer",
		Email: fxAddress, Password: passwordCanary, Status: "pending_verification",
	}
	vaultPath := filepath.Join(t.TempDir(), "test_accounts.json")
	vault := &integrationVault{Vault: NewVault(vaultPath)}
	if err := vault.Save(stored); err != nil {
		t.Fatalf("save account before inbox creation: %v", err)
	}

	mailbox := NewMailTM(cfg, nil)
	provisioned, err := mailbox.CreateInbox(context.Background(), stored)
	if err != nil {
		t.Fatalf("CreateInbox: %v", err)
	}
	if provisioned.Provider != "mailtm" || provisioned.ProviderAccountID != fxAcctID || provisioned.ProviderToken != tokenCanary {
		t.Fatalf("CreateInbox did not return the transcript provider state: %s", provisioned.String())
	}
	if err := vault.Save(provisioned); err != nil {
		t.Fatalf("save provisioned account: %v", err)
	}
	vaultInfo, err := os.Stat(vaultPath)
	if err != nil {
		t.Fatalf("stat integration vault: %v", err)
	}
	if got := vaultInfo.Mode().Perm(); got != 0o600 {
		t.Fatalf("integration vault mode = %04o, want 0600", got)
	}
	beforeRestart, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("read vault before restart: %v", err)
	}
	vault.Vault = NewVault(vaultPath)
	public, err := vault.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(public) != 1 || public[0].ID != stored.ID {
		t.Fatalf("List = %+v, want only %q", public, stored.ID)
	}
	encoded, err := json.Marshal(public)
	if err != nil {
		t.Fatalf("marshal public account list: %v", err)
	}
	assertNoSecrets(t, string(encoded))
	afterRestart, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("read vault after restart: %v", err)
	}
	if !bytes.Equal(beforeRestart, afterRestart) {
		t.Fatal("vault bytes changed when a fresh Vault read the same saved state")
	}
	if vault.revealCalls != 0 {
		t.Fatalf("public chain revealed credentials %d times before explicit disclosure", vault.revealCalls)
	}

	message, err := mailbox.Poll(context.Background(), provisioned, MatchRule{
		To: fxAddress, SubjectContains: "Verify", Since: sinceFixture(), LinkRegex: verifyChainRE,
		Timeout: 2 * time.Second, PollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	verification, err := ExtractVerification(message, verifyChainRE)
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	const wantLink = "https://secure.example.com/verify?token=newtoken11"
	assertExtractedLink(t, verification, "m-v-new", wantLink)
	if vault.revealCalls != 0 {
		t.Fatalf("mail polling and extraction unexpectedly revealed credentials %d times", vault.revealCalls)
	}

	revealed, err := vault.Reveal(stored.ID)
	if err != nil {
		t.Fatalf("explicit Reveal: %v", err)
	}
	if vault.revealCalls != 1 {
		t.Fatalf("explicit reveal calls = %d, want exactly one", vault.revealCalls)
	}
	if revealed.Password != passwordCanary || revealed.ProviderToken != tokenCanary || revealed.ProviderAccountID != fxAcctID {
		t.Fatal("explicit reveal did not return the credentials persisted by the integration chain")
	}
	if got := len(ts.requests()); got != 4 {
		t.Fatalf("integration protocol requests = %d, want create, token, list, and selected message only", got)
	}
	for _, id := range []string{"m-v-wrong", "m-v-mid", "m-v-old"} {
		if got := len(ts.requestsFor("GET", "/messages/"+id)); got != 0 {
			t.Fatalf("integration chain fetched unselected message %s %d times", id, got)
		}
	}
}

// ---------------------------------------------------------------------------
// Cross-cutting: no surface ever carries the bearer token or password.
// ---------------------------------------------------------------------------

func TestMailTMSecretsNeverLeak(t *testing.T) {
	var logBuf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(old)

	var surfaces []string
	addErr := func(err error) {
		if err != nil {
			surfaces = append(surfaces, errorSurfaces(err)...)
		}
	}

	// Rate-limited account creation (password in the request body).
	_, base1 := startTranscript(t,
		fx("GET", "/domains", 1, fxDomains),
		fx("POST", "/accounts", 1, fxRateLimited),
	)
	_, err := NewMailTM(Config{Provider: "mailtm", MailTMBase: base1}, nil).
		CreateInbox(context.Background(), Account{ID: "a", Email: fxAddress, Password: passwordCanary})
	addErr(err)

	// Hostile 401 echoing the bearer token back.
	_, base2 := startTranscript(t, fx("GET", "/messages?page=1", 1, fxBearerEcho401))
	_, err = NewMailTM(Config{Provider: "mailtm", MailTMBase: base2}, nil).
		Poll(context.Background(), provisionedAccount(), MatchRule{To: fxAddress, Timeout: time.Second, PollInterval: 5 * time.Millisecond})
	addErr(err)

	// Hostile 401 echoing the password back at token login.
	_, base3 := startTranscript(t,
		fx("GET", "/domains", 1, fxDomains),
		fx("POST", "/accounts", 1, fxAccountCreated),
		fx("POST", "/token", 1, fxTokenEchoesPassword),
	)
	_, err = NewMailTM(Config{Provider: "mailtm", MailTMBase: base3}, nil).
		CreateInbox(context.Background(), Account{ID: "a", Email: fxAddress, Password: passwordCanary})
	addErr(err)

	// Malformed JSON mid-flow.
	_, base4 := startTranscript(t,
		fx("GET", "/domains", 1, fxDomains),
		fx("POST", "/accounts", 1, fxAccountCreated),
		fx("POST", "/token", 1, fxMalformed),
	)
	_, err = NewMailTM(Config{Provider: "mailtm", MailTMBase: base4}, nil).
		CreateInbox(context.Background(), Account{ID: "a", Email: fxAddress, Password: passwordCanary})
	addErr(err)

	// Poll timeout.
	_, base5 := startTranscript(t, fx("GET", "/messages?page=1", 0, fxListOnlyOther))
	_, err = NewMailTM(Config{Provider: "mailtm", MailTMBase: base5}, nil).
		Poll(context.Background(), provisionedAccount(), MatchRule{To: fxAddress, Timeout: 120 * time.Millisecond, PollInterval: 10 * time.Millisecond})
	addErr(err)

	// Panic payloads: a typed error and a fully provisioned account.
	_, base6 := startTranscript(t,
		fx("GET", "/domains", 1, fxDomains),
		fx("POST", "/accounts", 1, fxAccountCreated),
		fx("POST", "/token", 1, fxTokenOK),
	)
	created, err := NewMailTM(Config{Provider: "mailtm", MailTMBase: base6}, nil).
		CreateInbox(context.Background(), Account{ID: "a", Email: fxAddress, Password: passwordCanary})
	if err != nil {
		t.Fatalf("setup create: %v", err)
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				surfaces = append(surfaces, fmt.Sprintf("%v", r), fmt.Sprintf("%+v", r), fmt.Sprintf("%#v", r))
			}
		}()
		panic(created)
	}()
	func() {
		defer func() {
			if r := recover(); r != nil {
				surfaces = append(surfaces, fmt.Sprintf("%v", r), fmt.Sprintf("%+v", r), fmt.Sprintf("%#v", r))
			}
		}()
		panic(&RateLimitError{Op: "create account", RetryAfter: 7 * time.Second})
	}()

	assertNoSecrets(t, surfaces...)
	if logBuf.Len() != 0 {
		t.Fatalf("provider wrote to the standard logger: %q", logBuf.String())
	}
}

// mail.tm serves list endpoints as a bare JSON array when the client sends
// Accept: application/json (this adapter does), and only wraps them in the
// JSON-LD hydra envelope for application/ld+json. Both shapes are real captures
// and both must decode, or every list call fails as "malformed".
var fxDomainsArray = rawJSON("HTTP/1.1 200 OK", `[
  {"id":"65f0a0000000000000000001","domain":"mailtm.fixture","isActive":true,"isPrivate":false,"createdAt":"2026-11-01T00:00:00+00:00","updatedAt":"2026-11-01T00:00:00+00:00"}
]`)

var fxListMixedArray = rawJSON("HTTP/1.1 200 OK", `[
  {"id":"m-good","from":{"address":"noreply@example.com","name":"No Reply"},"to":[{"address":"agent.red@mailtm.fixture","name":""}],"subject":"Verify your account","createdAt":"2026-11-18T10:07:00+00:00"}
]`)

func TestMailTMCreateInboxAcceptsBareArrayDomains(t *testing.T) {
	_, base := startTranscript(t,
		fx("GET", "/domains", 1, fxDomainsArray),
		fx("POST", "/accounts", 1, fxAccountCreated),
		fx("POST", "/token", 1, fxTokenOK),
	)
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil)
	out, err := mb.CreateInbox(context.Background(), Account{ID: "acct-1", Email: fxAddress, Password: passwordCanary})
	if err != nil {
		t.Fatalf("CreateInbox with a bare-array /domains response: %v", err)
	}
	if out.ProviderToken != tokenCanary {
		t.Fatalf("ProviderToken = %q, want the transcript token", out.ProviderToken)
	}
}

func TestMailTMListMessagesAcceptsBareArray(t *testing.T) {
	_, base := startTranscript(t, fx("GET", "/messages?page=1", 1, fxListMixedArray))
	mb := NewMailTM(Config{Provider: "mailtm", MailTMBase: base}, nil).(*mailTM)
	msgs, err := mb.listMessages(context.Background(), tokenCanary)
	if err != nil {
		t.Fatalf("listMessages with a bare-array /messages response: %v", err)
	}
	if len(msgs) != 1 || msgs[0].ID != "m-good" {
		t.Fatalf("decoded messages = %+v, want the m-good entry", msgs)
	}
}
