package programs

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"obsidra/requestpolicy"
)

const (
	bcEngagementsPage1 = `{"engagements":[
 {"name":"Acme","briefUrl":"/engagements/acme","accessStatus":"open","isPrivate":false,"isDemo":false,"endsAt":null,
  "rewardSummary":{"minReward":"$100","maxReward":"$1,500"},"serviceLevel":"Platform","industryName":"Software"},
 {"name":"Globex","briefUrl":"/engagements/globex","accessStatus":"open","isPrivate":false,"isDemo":false,
  "endsAt":"2020-01-01T00:00:00Z","rewardSummary":{"minReward":"Points","maxReward":"$500"},"serviceLevel":"Self-managed","industryName":"Software"}
],"paginationMeta":{"limit":24,"totalCount":3}}`

	bcEngagementsPage2 = `{"engagements":[
 {"name":"Initech","briefUrl":"/engagements/initech","accessStatus":"private","isPrivate":true,"isDemo":false,"endsAt":null}
],"paginationMeta":{"limit":24,"totalCount":3}}`

	bcSessionOK        = `{"id":"sess-1","secondsRemaining":1000,"saml":true}`
	bcSessionForbidden = `{"message":"Forbidden"}`
	bcInvitesEmpty     = `{"invites":[],"paginationMeta":{"limit":50,"totalCount":0}}`
)

var (
	bcPage1URI = "/engagements.json?category=&sort_by=name&sort_direction=asc&page=1"
	bcPage2URI = "/engagements.json?category=&sort_by=name&sort_direction=asc&page=2"
)

// bugcrowdRecorded is one request the test server saw.
type bugcrowdRecorded struct {
	Path   string
	Query  string
	URI    string
	Cookie string
	Agent  string
}

// bugcrowdRecorder collects what the client sent. The handler runs on another
// goroutine, so every read goes through the mutex.
type bugcrowdRecorder struct {
	mu       sync.Mutex
	requests []bugcrowdRecorded
}

func (r *bugcrowdRecorder) add(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests = append(r.requests, bugcrowdRecorded{
		Path: req.URL.Path, Query: req.URL.RawQuery, URI: req.URL.RequestURI(),
		Cookie: req.Header.Get("Cookie"), Agent: req.Header.Get("User-Agent"),
	})
}

func (r *bugcrowdRecorder) all() []bugcrowdRecorded {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]bugcrowdRecorded, len(r.requests))
	copy(out, r.requests)
	return out
}

// bugcrowdTestServer serves a body for a request URI ("/path?query") or, when the
// URI is not registered, for its path. Anything else is a 404.
func bugcrowdTestServer(t *testing.T, routes map[string]string) (*httptest.Server, *bugcrowdRecorder) {
	t.Helper()
	rec := &bugcrowdRecorder{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		rec.add(req)
		body, ok := routes[req.URL.RequestURI()]
		if !ok {
			body, ok = routes[req.URL.Path]
		}
		if !ok {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(ts.Close)
	return ts, rec
}

func bugcrowdListClient(ts *httptest.Server, session string) *BugcrowdClient {
	c := NewBugcrowdClient(session)
	c.BaseURL = ts.URL
	c.HTTP = ts.Client()
	c.MinInterval = 0
	return c
}

func bcHandles(programs []Snapshot) map[string]Snapshot {
	out := make(map[string]Snapshot, len(programs))
	for _, p := range programs {
		out[p.Handle] = p
	}
	return out
}

func TestBugcrowdListProgramsPublic(t *testing.T) {
	ts, rec := bugcrowdTestServer(t, map[string]string{
		bcPage1URI: bcEngagementsPage1,
		bcPage2URI: bcEngagementsPage2,
	})
	c := bugcrowdListClient(ts, "")
	programs, err := c.ListPrograms(context.Background())
	if err != nil {
		t.Fatalf("ListPrograms: %v", err)
	}
	if len(programs) != 3 {
		t.Fatalf("programs = %d, want 3 (%v)", len(programs), bcHandles(programs))
	}
	byHandle := bcHandles(programs)
	acme, ok := byHandle["acme"]
	if !ok || !acme.OffersBounties || acme.State != "open" || acme.Name != "Acme" || acme.Private {
		t.Fatalf("acme = %+v", acme)
	}
	globex, ok := byHandle["globex"]
	if !ok || !globex.OffersBounties || globex.State != "closed" {
		t.Fatalf("globex = %+v", globex)
	}
	initech, ok := byHandle["initech"]
	if !ok || !initech.Private {
		t.Fatalf("initech = %+v", initech)
	}
	for _, req := range rec.all() {
		if req.Path == "/auth/session" {
			t.Fatalf("a client without a session must not check one: %+v", req)
		}
	}
}

func TestBugcrowdListingMissingTotalCountFails(t *testing.T) {
	ts, _ := bugcrowdTestServer(t, map[string]string{
		"/engagements.json": `{"engagements":[{"name":"Acme","briefUrl":"/engagements/acme","accessStatus":"open"}]}`,
	})
	_, err := bugcrowdListClient(ts, "").ListPrograms(context.Background())
	if err == nil || !strings.Contains(err.Error(), "totalCount") {
		t.Fatalf("err = %v, want a totalCount format error", err)
	}
}

func TestBugcrowdListingShortListFails(t *testing.T) {
	ts, _ := bugcrowdTestServer(t, map[string]string{
		bcPage1URI: `{"engagements":[
			{"name":"Acme","briefUrl":"/engagements/acme","accessStatus":"open"},
			{"name":"Globex","briefUrl":"/engagements/globex","accessStatus":"open"}],
			"paginationMeta":{"limit":24,"totalCount":3}}`,
		bcPage2URI: `{"engagements":[],"paginationMeta":{"limit":24,"totalCount":3}}`,
	})
	_, err := bugcrowdListClient(ts, "").ListPrograms(context.Background())
	if err == nil || !strings.Contains(err.Error(), "returned 2 of 3") {
		t.Fatalf("err = %v, want a short-listing error", err)
	}
}

func TestBugcrowdListingRejectsForeignBriefURL(t *testing.T) {
	ts, _ := bugcrowdTestServer(t, map[string]string{
		bcPage1URI: `{"engagements":[
			{"name":"Evil","briefUrl":"https://evil.test/x","accessStatus":"open"}],
			"paginationMeta":{"limit":24,"totalCount":1}}`,
	})
	_, err := bugcrowdListClient(ts, "").ListPrograms(context.Background())
	if err == nil || !strings.Contains(err.Error(), "https://evil.test/x") {
		t.Fatalf("err = %v, want the offending briefUrl named", err)
	}
}

func TestBugcrowdListingSkipsDemoButCountsIt(t *testing.T) {
	ts, _ := bugcrowdTestServer(t, map[string]string{
		bcPage1URI: `{"engagements":[
			{"name":"Demo","briefUrl":"/engagements/demo","accessStatus":"open","isDemo":true},
			{"name":"Acme","briefUrl":"/engagements/acme","accessStatus":"open"}],
			"paginationMeta":{"limit":24,"totalCount":2}}`,
	})
	programs, err := bugcrowdListClient(ts, "").ListPrograms(context.Background())
	if err != nil {
		t.Fatalf("ListPrograms: %v", err)
	}
	if len(programs) != 1 || programs[0].Handle != "acme" {
		t.Fatalf("programs = %v, want only acme", bcHandles(programs))
	}
}

func TestBugcrowdPointsOnlyRewardIsNotABounty(t *testing.T) {
	ts, _ := bugcrowdTestServer(t, map[string]string{
		bcPage1URI: `{"engagements":[
			{"name":"Points","briefUrl":"/engagements/points","accessStatus":"open",
			 "rewardSummary":{"minReward":"Points","maxReward":"Points"}}],
			"paginationMeta":{"limit":24,"totalCount":1}}`,
	})
	programs, err := bugcrowdListClient(ts, "").ListPrograms(context.Background())
	if err != nil {
		t.Fatalf("ListPrograms: %v", err)
	}
	if len(programs) != 1 || programs[0].OffersBounties {
		t.Fatalf("a points-only reward must not count as a bounty: %+v", programs)
	}
}

func TestBugcrowdListingChecksSessionBeforeAndAfter(t *testing.T) {
	ts, rec := bugcrowdTestServer(t, map[string]string{
		"/auth/session":             bcSessionOK,
		bcPage1URI:                  bcEngagementsPage1,
		bcPage2URI:                  bcEngagementsPage2,
		"/engagements/invites.json": bcInvitesEmpty,
	})
	_, err := bugcrowdListClient(ts, "cookie-value").ListPrograms(context.Background())
	if err != nil {
		t.Fatalf("ListPrograms: %v", err)
	}
	var sessionAt []int
	var pageAt []int
	for i, req := range rec.all() {
		switch {
		case req.Path == "/auth/session":
			sessionAt = append(sessionAt, i)
		case req.Path == "/engagements.json":
			pageAt = append(pageAt, i)
		}
	}
	if len(sessionAt) != 2 {
		t.Fatalf("session checks = %d, want 2 (%v)", len(sessionAt), rec.all())
	}
	if sessionAt[0] > pageAt[0] {
		t.Fatal("the first session check must come before the first page")
	}
	if sessionAt[1] < pageAt[len(pageAt)-1] {
		t.Fatal("the second session check must come after the last page")
	}
}

func TestBugcrowdListingSessionEndedMidPageFails(t *testing.T) {
	var mu sync.Mutex
	sessionCalls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch req.URL.Path {
		case "/auth/session":
			mu.Lock()
			sessionCalls++
			n := sessionCalls
			mu.Unlock()
			if n == 1 {
				_, _ = w.Write([]byte(bcSessionOK))
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(bcSessionForbidden))
		case "/engagements.json":
			switch req.URL.Query().Get("page") {
			case "1":
				_, _ = w.Write([]byte(bcEngagementsPage1))
			default:
				_, _ = w.Write([]byte(bcEngagementsPage2))
			}
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(ts.Close)
	c := bugcrowdListClient(ts, "cookie-value")
	_, err := c.ListPrograms(context.Background())
	if !errors.Is(err, ErrBugcrowdSessionExpired) {
		t.Fatalf("err = %v, want ErrBugcrowdSessionExpired", err)
	}
}

func TestBugcrowdInvitesEmptyIsFine(t *testing.T) {
	ts, _ := bugcrowdTestServer(t, map[string]string{
		"/auth/session":             bcSessionOK,
		bcPage1URI:                  `{"engagements":[{"name":"Acme","briefUrl":"/engagements/acme","accessStatus":"open"}],"paginationMeta":{"limit":24,"totalCount":1}}`,
		"/engagements/invites.json": bcInvitesEmpty,
	})
	c := bugcrowdListClient(ts, "cookie-value")
	programs, err := c.ListPrograms(context.Background())
	if err != nil || len(programs) != 1 {
		t.Fatalf("ListPrograms = (%d, %v)", len(programs), err)
	}
	if err := c.InviteError(); err != nil {
		t.Fatalf("InviteError = %v, want nil", err)
	}
}

func TestBugcrowdInviteParseFailureFailsOpen(t *testing.T) {
	ts, _ := bugcrowdTestServer(t, map[string]string{
		"/auth/session":             bcSessionOK,
		bcPage1URI:                  `{"engagements":[{"name":"Acme","briefUrl":"/engagements/acme","accessStatus":"open"}],"paginationMeta":{"limit":24,"totalCount":1}}`,
		"/engagements/invites.json": `{"invites":[{"unexpected":true}],"paginationMeta":{"limit":50,"totalCount":1}}`,
	})
	c := bugcrowdListClient(ts, "cookie-value")
	programs, err := c.ListPrograms(context.Background())
	if err != nil || len(programs) != 1 {
		t.Fatalf("an unparseable invite must not fail the listing: (%d, %v)", len(programs), err)
	}
	if c.InviteError() == nil {
		t.Fatal("InviteError must report the unparseable invite")
	}
}

func TestBugcrowdInvitedProgramIsMarked(t *testing.T) {
	ts, _ := bugcrowdTestServer(t, map[string]string{
		"/auth/session": bcSessionOK,
		bcPage1URI:      `{"engagements":[{"name":"Acme","briefUrl":"/engagements/acme","accessStatus":"open"}],"paginationMeta":{"limit":24,"totalCount":1}}`,
		"/engagements/invites.json": `{"invites":[{"id":"inv-1","status":"pending","isPrivate":true,"isDemo":false,
			"teaserTitle":"Umbrella","engagementBriefDetails":{"briefUrl":"/engagements/umbrella"}}],
			"paginationMeta":{"limit":50,"totalCount":1}}`,
	})
	programs, err := bugcrowdListClient(ts, "cookie-value").ListPrograms(context.Background())
	if err != nil {
		t.Fatalf("ListPrograms: %v", err)
	}
	umbrella, ok := bcHandles(programs)["umbrella"]
	if !ok || !umbrella.Invited || !umbrella.Private || umbrella.Name != "Umbrella" {
		t.Fatalf("umbrella = %+v, all programs = %v", umbrella, bcHandles(programs))
	}
}

func TestBugcrowdUserAgentIsACommonBrowserIdentity(t *testing.T) {
	ts, rec := bugcrowdTestServer(t, map[string]string{
		bcPage1URI: `{"engagements":[{"name":"Acme","briefUrl":"/engagements/acme","accessStatus":"open"}],"paginationMeta":{"limit":24,"totalCount":1}}`,
	})
	if _, err := bugcrowdListClient(ts, "").ListPrograms(context.Background()); err != nil {
		t.Fatalf("ListPrograms: %v", err)
	}
	reqs := rec.all()
	if len(reqs) == 0 {
		t.Fatal("no request was recorded")
	}
	if got := reqs[0].Agent; got != requestpolicy.DefaultAssessmentUserAgent {
		t.Fatalf("User-Agent = %q, want the shared browser identity", got)
	}
	for _, forbidden := range []string{"obsidra", "github.com", "the SDK", "+http", "sdk"} {
		if strings.Contains(strings.ToLower(reqs[0].Agent), forbidden) {
			t.Fatalf("User-Agent names %q: %q", forbidden, reqs[0].Agent)
		}
	}
}

func TestBugcrowdStatsMapsAveragePayoutOnly(t *testing.T) {
	ts, _ := bugcrowdTestServer(t, map[string]string{
		"/engagements/acme/statistics": `{"rewardedVulnerabilities":17,"averagePayout":"$666.17","validSubmissionCount":null,"validationWithin":"16 days"}`,
	})
	stats, table, err := bugcrowdListClient(ts, "").FetchProgramStats(context.Background(), "acme")
	if err != nil {
		t.Fatalf("FetchProgramStats: %v", err)
	}
	if stats == nil {
		t.Fatal("stats = nil")
	}
	if stats.AverageBountyLower != 666.17 || stats.AverageBountyUpper != 666.17 {
		t.Fatalf("average bounty = %v..%v, want 666.17", stats.AverageBountyLower, stats.AverageBountyUpper)
	}
	// The platform reported none of these, so they must stay unknown rather than be
	// derived from fields that mean something else (validation time, submissions).
	if stats.BountyTimeDays != 0 || stats.FirstResponseDays != 0 || stats.ReportsReceived90d != 0 || stats.ResolvedReportCount != 0 {
		t.Fatalf("invented stats: %+v", stats)
	}
	if stats.CapturedAt.IsZero() {
		t.Fatal("CapturedAt is zero")
	}
	if len(table.Rows) != 0 {
		t.Fatalf("a statistics read is not a bounty table: %+v", table)
	}
}

func TestBugcrowdStatsNullPayoutDegrades(t *testing.T) {
	ts, _ := bugcrowdTestServer(t, map[string]string{
		"/engagements/acme/statistics": `{"rewardedVulnerabilities":null,"averagePayout":null,"validSubmissionCount":null,"validationWithin":null}`,
	})
	stats, _, err := bugcrowdListClient(ts, "").FetchProgramStats(context.Background(), "acme")
	if err != nil {
		t.Fatalf("FetchProgramStats: %v", err)
	}
	if stats == nil || stats.AverageBountyUpper != 0 {
		t.Fatalf("null payout stats = %+v", stats)
	}
}

func TestBugcrowdRetries429Once(t *testing.T) {
	old := bugcrowdRetryBase
	bugcrowdRetryBase = time.Millisecond
	t.Cleanup(func() { bugcrowdRetryBase = old })

	var mu sync.Mutex
	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"message":"slow down"}`))
			return
		}
		_, _ = w.Write([]byte(bcSessionOK))
	}))
	t.Cleanup(ts.Close)
	c := bugcrowdListClient(ts, "cookie-value")
	ok, err := c.sessionValid(context.Background())
	if err != nil || !ok {
		t.Fatalf("sessionValid = (%v, %v), want (true, nil)", ok, err)
	}
	if calls != 2 {
		t.Fatalf("requests = %d, want exactly 2", calls)
	}
}

func TestBugcrowdBlockedOnHTML403And406(t *testing.T) {
	cases := []struct {
		name   string
		status int
		ctype  string
		body   string
	}{
		{"403 html", http.StatusForbidden, "text/html", "<html>blocked</html>"},
		{"406 not json", http.StatusNotAcceptable, "text/plain", "not acceptable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("Content-Type", tc.ctype)
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(ts.Close)
			ok, err := bugcrowdListClient(ts, "cookie-value").sessionValid(context.Background())
			if ok || !errors.Is(err, ErrBugcrowdBlocked) {
				t.Fatalf("sessionValid = (%v, %v), want ErrBugcrowdBlocked", ok, err)
			}
		})
	}
}

func TestBugcrowdThrottleSpacesRequests(t *testing.T) {
	var mu sync.Mutex
	var at []time.Time
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		at = append(at, time.Now())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(bcSessionOK))
	}))
	t.Cleanup(ts.Close)
	c := bugcrowdListClient(ts, "cookie-value")
	c.MinInterval = 50 * time.Millisecond
	for i := 0; i < 2; i++ {
		if _, err := c.sessionValid(context.Background()); err != nil {
			t.Fatalf("sessionValid: %v", err)
		}
	}
	if len(at) != 2 {
		t.Fatalf("requests = %d, want 2", len(at))
	}
	if gap := at[1].Sub(at[0]); gap < 40*time.Millisecond {
		t.Fatalf("requests were %v apart, want at least the 50ms throttle", gap)
	}
}

func TestBugcrowdErrorsDoNotLeakSession(t *testing.T) {
	old := bugcrowdRetryBase
	bugcrowdRetryBase = time.Millisecond
	t.Cleanup(func() { bugcrowdRetryBase = old })

	const secret = "super-secret-cookie-value"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch req.URL.Path {
		case "/auth/session":
			_, _ = w.Write([]byte(bcSessionOK))
		default:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"boom"}`))
		}
	}))
	t.Cleanup(ts.Close)
	_, err := bugcrowdListClient(ts, secret).ListPrograms(context.Background())
	if err == nil {
		t.Fatal("want an error from the failing listing")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked the session cookie: %q", err.Error())
	}
}

func TestBugcrowdCredentialExpiryFromSessionCheck(t *testing.T) {
	ts, _ := bugcrowdTestServer(t, map[string]string{
		"/auth/session": bcSessionOK,
		bcPage1URI:      `{"engagements":[{"name":"Acme","briefUrl":"/engagements/acme","accessStatus":"open"}],"paginationMeta":{"limit":24,"totalCount":1}}`,
	})
	before := time.Now()
	c := bugcrowdListClient(ts, "cookie-value")
	if _, err := c.ListPrograms(context.Background()); err != nil {
		t.Fatalf("ListPrograms: %v", err)
	}
	expiry, ok := c.CredentialExpiry()
	if !ok {
		t.Fatal("CredentialExpiry = false after a session check")
	}
	want := before.Add(1000 * time.Second)
	if d := expiry.Sub(want); d < -5*time.Second || d > 5*time.Second {
		t.Fatalf("expiry = %v, want about %v", expiry, want)
	}
}

// Spec §6.7: one retry, jittered. The jitter hook is a variable so the bounds
// can be pinned without depending on the random draw.
func TestBugcrowdRetryWaitIsJittered(t *testing.T) {
	oldBase, oldJitter := bugcrowdRetryBase, bugcrowdJitter
	t.Cleanup(func() { bugcrowdRetryBase, bugcrowdJitter = oldBase, oldJitter })
	bugcrowdRetryBase = time.Second
	cases := []struct {
		draw float64
		want time.Duration
	}{
		{0, 800 * time.Millisecond},
		{0.5, time.Second},
		{1, 1200 * time.Millisecond},
	}
	for _, tc := range cases {
		draw := tc.draw
		bugcrowdJitter = func() float64 { return draw }
		if got := bugcrowdRetryWait(); got != tc.want {
			t.Fatalf("draw %.1f: wait = %v, want %v", draw, got, tc.want)
		}
	}
}

func TestBugcrowdRetryWaitSkipsNonPositiveBase(t *testing.T) {
	oldBase, oldJitter := bugcrowdRetryBase, bugcrowdJitter
	t.Cleanup(func() { bugcrowdRetryBase, bugcrowdJitter = oldBase, oldJitter })
	bugcrowdRetryBase = 0
	bugcrowdJitter = func() float64 { return 0.5 }
	if got := bugcrowdRetryWait(); got != 0 {
		t.Fatalf("wait with zero base = %v, want 0", got)
	}
}
