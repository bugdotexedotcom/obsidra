package programs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"obsidra/requestpolicy"
)

// Bugcrowd has no researcher API: this reads the JSON the bugcrowd.com web app
// itself loads. It is undocumented and can change without notice.
const (
	bugcrowdBaseURL  = "https://bugcrowd.com"
	bugcrowdMaxPages = 200
	// The invitations page reads 50 at a time; its wrapper is verified, the item
	// shape is not (an account with pending invitations has not been seen yet).
	bugcrowdInvitesPerPage = 50
	bugcrowdMaxInvitePages = 10
)

// bugcrowdRetryBase is the backoff when a 429 carries no Retry-After: a variable
// so tests shrink it instead of sleeping.
var bugcrowdRetryBase = 2 * time.Second

// bugcrowdJitter draws [0,1) for the retry backoff; a variable so tests pin the
// distribution bounds instead of depending on a random draw.
var bugcrowdJitter = rand.Float64

// bugcrowdRetryWait is the single retry's wait before a 5xx request: the base with
// ±20% jitter, so two pollers started together do not retry in lockstep.
func bugcrowdRetryWait() time.Duration {
	base := bugcrowdRetryBase
	if base <= 0 {
		return 0
	}
	return time.Duration(float64(base) * (0.8 + 0.4*bugcrowdJitter()))
}

var (
	// ErrBugcrowdSessionExpired means bugcrowd no longer accepts the session
	// cookie. A dead session still answers the public listing with HTTP 200, so
	// callers must classify this error, never treat the short listing as removal.
	ErrBugcrowdSessionExpired = errors.New("bugcrowd: session expired or invalid; save a fresh _bugcrowd_session cookie")
	// ErrBugcrowdBlocked means the site's WAF refused the request.
	ErrBugcrowdBlocked = errors.New("bugcrowd: request blocked (HTTP 403/406 without a JSON body); wait a few hours or lower the request rate")
)

// BugcrowdClient reads programs from Bugcrowd. It uses the official Hacker
// API when APIToken is set, and the legacy web JSON endpoints otherwise. It is
// safe for concurrent use but the poller drives it sequentially.
type BugcrowdClient struct {
	// historySpent counts history walks in this client (one per poll round), bounded
	// by bugcrowdHistoryBudget so one round cannot fire hundreds of requests.
	historySpent int
	// APIToken is the Hacker API Authorization value ("Token id:secret" or the
	// bare id:secret). When set, engagements, scope and briefs come from the
	// official API. Empty keeps the legacy web/session mode.
	APIToken string
	// APIBaseURL overrides the Hacker API root (tests only).
	APIBaseURL string
	// Session is the _bugcrowd_session cookie value, or a full Cookie header.
	// Empty means public-only mode. With APIToken it is optional and only used
	// for pending invitations and public statistics.
	Session string
	// BaseURL is the site root; empty means "https://bugcrowd.com".
	BaseURL string
	// HTTP is the transport; nil means a shared client with a 60s timeout.
	HTTP *http.Client
	// MinInterval throttles consecutive requests. NewBugcrowdClient sets 1s;
	// 0 disables the throttle, which is what tests do.
	MinInterval time.Duration
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Proxy routes requests through an HTTP/SOCKS proxy when the platform blocks this
	// egress. nil means direct.
	Proxy *url.URL

	mu        sync.Mutex
	lastCall  time.Time
	expiry    *time.Time
	inviteErr error

	apiMu          sync.Mutex
	apiEngagements map[string]bugcrowdAPIEngagement
}

// NewBugcrowdClient returns a client for the given session cookie. An empty
// session works in public-only mode. It performs no network call.
func NewBugcrowdClient(session string) *BugcrowdClient {
	return &BugcrowdClient{
		Session: strings.TrimSpace(session),
		HTTP: &http.Client{
			Timeout:       60 * time.Second,
			Transport:     PreferIPv4TransportVia(nil),
			CheckRedirect: platformRedirectPolicy("bugcrowd.com"),
		},
		MinInterval: time.Second,
		Now:         time.Now,
	}
}

// httpClient returns the client transport. Proxy is set after construction (the
// poller resolves it from the environment), so a non-nil Proxy must rebuild the
// transport instead of reusing the direct one from NewBugcrowdClient.
func (c *BugcrowdClient) httpClient() *http.Client {
	if c.Proxy == nil && c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{
		Timeout:       60 * time.Second,
		Transport:     PreferIPv4TransportVia(c.Proxy),
		CheckRedirect: platformRedirectPolicy("bugcrowd.com"),
	}
}

func (c *BugcrowdClient) base() string {
	if raw := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/"); raw != "" {
		return raw
	}
	return bugcrowdBaseURL
}

func (c *BugcrowdClient) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// authenticated reports whether the client carries a session cookie.
func (c *BugcrowdClient) authenticated() bool { return c.Session != "" }

// cookieHeader builds the Cookie header value. A session that already contains
// "=" is treated as a full Cookie header so tests and operators can pass either.
func (c *BugcrowdClient) cookieHeader() string {
	if strings.Contains(c.Session, "=") {
		return c.Session
	}
	return "_bugcrowd_session=" + c.Session
}

// InviteError reports why the pending-invitation read was skipped or partial in
// the last listing. Invitations fail open: a shape change costs the invite list,
// never the platform. The poller logs this.
func (c *BugcrowdClient) InviteError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inviteErr
}

func (c *BugcrowdClient) setInviteError(err error) {
	c.mu.Lock()
	c.inviteErr = err
	c.mu.Unlock()
}

// bugcrowdResponse is one HTTP response, already read.
type bugcrowdResponse struct {
	Status int
	Header http.Header
	Body   []byte
}

func (r *bugcrowdResponse) isJSON() bool {
	return strings.Contains(r.Header.Get("Content-Type"), "json")
}

func (r *bugcrowdResponse) isRedirect() bool {
	return r.Status >= 300 && r.Status < 400
}

// throttle waits out the remainder of MinInterval since the previous request.
func (c *BugcrowdClient) throttle(ctx context.Context) error {
	c.mu.Lock()
	var wait time.Duration
	if c.MinInterval > 0 && !c.lastCall.IsZero() {
		wait = c.MinInterval - c.now().Sub(c.lastCall)
	}
	c.mu.Unlock()
	if wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	c.mu.Lock()
	c.lastCall = c.now()
	c.mu.Unlock()
	return nil
}

// do performs one request, with one retry on 429 (honouring Retry-After) and on
// 5xx. The session travels in a header only, so no error string can carry it.
func (c *BugcrowdClient) do(ctx context.Context, requestURI, accept string) (*bugcrowdResponse, error) {
	for attempt := 0; ; attempt++ {
		res, err := c.doOnce(ctx, requestURI, accept)
		if err != nil {
			return nil, err
		}
		if attempt > 0 {
			return res, nil
		}
		var wait time.Duration
		switch {
		case res.Status == http.StatusTooManyRequests:
			wait = bugcrowdRetryDelay(res.Header.Get("Retry-After"))
		case res.Status >= 500:
			wait = bugcrowdRetryWait()
		default:
			return res, nil
		}
		if err := sleepContext(ctx, wait); err != nil {
			return nil, err
		}
	}
}

// doOnce performs exactly one request.
func (c *BugcrowdClient) doOnce(ctx context.Context, requestURI, accept string) (*bugcrowdResponse, error) {
	if err := c.throttle(ctx); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base()+requestURI, nil)
	if err != nil {
		return nil, fmt.Errorf("bugcrowd: build request: %w", err)
	}
	req.Header.Set("User-Agent", requestpolicy.DefaultAssessmentUserAgent)
	req.Header.Set("Accept", accept)
	if c.authenticated() {
		req.Header.Set("Cookie", c.cookieHeader())
	}
	httpClient := c.httpClient()
	res, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("bugcrowd: %s: %w", requestURI, err)
	}
	defer res.Body.Close() //nolint:errcheck // read-only body, close error is irrelevant
	body, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("bugcrowd: read response: %w", err)
	}
	return &bugcrowdResponse{Status: res.StatusCode, Header: res.Header, Body: body}, nil
}

// sessionValid asks bugcrowd whether the session cookie is logged in. A signed-out
// site answers 403 with a JSON body; the WAF answers 403/406 with something else.
func (c *BugcrowdClient) sessionValid(ctx context.Context) (bool, error) {
	res, err := c.do(ctx, "/auth/session?update_activity=false", "application/json")
	if err != nil {
		return false, err
	}
	switch {
	case res.Status == http.StatusOK:
		var s struct {
			SecondsRemaining float64 `json:"secondsRemaining"`
		}
		if json.Unmarshal(res.Body, &s) == nil && s.SecondsRemaining > 0 {
			t := c.now().Add(time.Duration(s.SecondsRemaining) * time.Second)
			c.mu.Lock()
			c.expiry = &t
			c.mu.Unlock()
		}
		return true, nil
	case res.Status == http.StatusUnauthorized:
		return false, nil
	case res.Status == http.StatusForbidden && res.isJSON():
		return false, nil // signed out: {"message":"Forbidden"}
	case res.Status == http.StatusForbidden || res.Status == http.StatusNotAcceptable:
		return false, ErrBugcrowdBlocked
	case res.isRedirect():
		return false, nil
	default:
		return false, fmt.Errorf("bugcrowd: session check: HTTP %d", res.Status)
	}
}

// classify turns a non-200 response into the right typed error.
func (c *BugcrowdClient) classify(res *bugcrowdResponse) error {
	switch {
	case res.Status == http.StatusUnauthorized:
		return ErrBugcrowdSessionExpired
	case res.Status == http.StatusForbidden && res.isJSON():
		return ErrBugcrowdSessionExpired
	case res.Status == http.StatusForbidden || res.Status == http.StatusNotAcceptable:
		return ErrBugcrowdBlocked
	case res.isRedirect():
		if c.authenticated() {
			return ErrBugcrowdSessionExpired
		}
		return errors.New("bugcrowd: redirected to a sign-in page")
	default:
		return fmt.Errorf("bugcrowd: HTTP %d", res.Status)
	}
}

// getJSON reads one JSON endpoint into into.
func (c *BugcrowdClient) getJSON(ctx context.Context, requestURI string, into any) error {
	res, err := c.do(ctx, requestURI, "application/json")
	if err != nil {
		return err
	}
	if res.Status != http.StatusOK {
		return c.classify(res)
	}
	if err := json.Unmarshal(res.Body, into); err != nil {
		return fmt.Errorf("bugcrowd: decode response: %w", err)
	}
	return nil
}

// bugcrowdListingPage is one page of /engagements.json.
type bugcrowdListingPage struct {
	Engagements    []json.RawMessage `json:"engagements"`
	PaginationMeta struct {
		Limit      int `json:"limit"`
		TotalCount int `json:"totalCount"`
	} `json:"paginationMeta"`
}

// bugcrowdEngagement is the listing item fields this client uses.
type bugcrowdEngagement struct {
	Name          string  `json:"name"`
	BriefURL      string  `json:"briefUrl"`
	AccessStatus  string  `json:"accessStatus"`
	IsPrivate     bool    `json:"isPrivate"`
	IsDemo        bool    `json:"isDemo"`
	EndsAt        *string `json:"endsAt"`
	ServiceLevel  string  `json:"serviceLevel"`
	IndustryName  string  `json:"industryName"`
	RewardSummary *struct {
		MinReward string `json:"minReward"`
		MaxReward string `json:"maxReward"`
	} `json:"rewardSummary"`
}

// ListPrograms implements the server's programSource for bugcrowd. It uses the
// official Hacker API when an API token is configured, and the legacy web JSON
// listing otherwise.
func (c *BugcrowdClient) ListPrograms(ctx context.Context) ([]Snapshot, error) {
	if strings.TrimSpace(c.APIToken) != "" {
		return c.apiListEngagements(ctx, true)
	}
	return c.listProgramsWeb(ctx)
}

// listProgramsWeb is the legacy cookie/public listing path.
func (c *BugcrowdClient) listProgramsWeb(ctx context.Context) ([]Snapshot, error) {
	c.setInviteError(nil)
	if c.authenticated() {
		ok, err := c.sessionValid(ctx)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, ErrBugcrowdSessionExpired
		}
	}

	listed := make(map[string]bool)  // every item, including skipped demos
	handles := make(map[string]bool) // programs kept
	total := -1
	var out []Snapshot
	for page := 1; ; page++ {
		if page > bugcrowdMaxPages {
			return nil, fmt.Errorf("bugcrowd: list engagements: more than %d pages", bugcrowdMaxPages)
		}
		var p bugcrowdListingPage
		requestURI := fmt.Sprintf("/engagements.json?category=&sort_by=name&sort_direction=asc&page=%d", page)
		if err := c.getJSON(ctx, requestURI, &p); err != nil {
			return nil, fmt.Errorf("bugcrowd: list engagements page %d: %w", page, err)
		}
		if total < 0 {
			total = p.PaginationMeta.TotalCount
			if total <= 0 && len(p.Engagements) > 0 {
				// Without a total we cannot tell a full listing from a cut-off one.
				return nil, errors.New("bugcrowd: list engagements: response has no paginationMeta.totalCount (format changed?)")
			}
		}
		for _, raw := range p.Engagements {
			var e bugcrowdEngagement
			if err := json.Unmarshal(raw, &e); err != nil {
				return nil, fmt.Errorf("bugcrowd: list engagements page %d: decode item: %w", page, err)
			}
			brief, ok := bugcrowdBriefPath(e.BriefURL)
			if !ok {
				return nil, fmt.Errorf("bugcrowd: list engagements page %d: unexpected briefUrl %q", page, e.BriefURL)
			}
			listed[brief] = true
			prog, keep := c.parseEngagement(e)
			if !keep || handles[prog.Handle] {
				continue
			}
			handles[prog.Handle] = true
			out = append(out, prog)
		}
		if len(p.Engagements) == 0 || len(listed) >= total {
			break
		}
	}
	if len(listed) < total {
		return nil, fmt.Errorf("bugcrowd: listing returned %d of %d engagements; it changed while paging", len(listed), total)
	}

	if c.authenticated() {
		ok, err := c.sessionValid(ctx)
		if err != nil {
			return nil, fmt.Errorf("bugcrowd: session check after listing: %w", err)
		}
		if !ok {
			// An expired session still answers with the public listing: the private
			// programs are missing from it, which must never read as removal.
			return nil, fmt.Errorf("bugcrowd: session ended while listing, so private programs may be missing: %w", ErrBugcrowdSessionExpired)
		}
		out = c.addInvited(ctx, out)
	}
	return out, nil
}

// parseEngagement maps one listing item. keep is false for demos.
func (c *BugcrowdClient) parseEngagement(e bugcrowdEngagement) (Snapshot, bool) {
	if e.IsDemo {
		return Snapshot{}, false
	}
	handle, ok := bugcrowdHandleFromBrief(e.BriefURL)
	if !ok {
		return Snapshot{}, false
	}
	p := Snapshot{
		Platform:            PlatformBugcrowd,
		Handle:              handle,
		Name:                strings.TrimSpace(e.Name),
		State:               "open",
		Private:             e.IsPrivate || (e.AccessStatus != "" && e.AccessStatus != "open"),
		AccessKnown:         true,
		OffersBountiesKnown: true,
	}
	if e.EndsAt != nil {
		if t, err := time.Parse(time.RFC3339, *e.EndsAt); err == nil && t.Before(c.now()) {
			p.State = "closed"
		}
	}
	if e.RewardSummary != nil {
		p.OffersBounties = bugcrowdRewardIsMoney(e.RewardSummary.MaxReward)
	}
	return p, true
}

// bugcrowdRewardIsMoney reports whether a reward string is money. "Points" alone is
// not a bounty; "Points - $1,500" is, because the maximum is money.
func bugcrowdRewardIsMoney(maxReward string) bool {
	s := strings.TrimSpace(maxReward)
	if !strings.ContainsAny(s, "$€£") {
		return false
	}
	return strings.ContainsAny(s, "0123456789")
}

// bugcrowdBriefPath validates a listing briefUrl and returns its canonical path.
func bugcrowdBriefPath(brief string) (string, bool) {
	if brief == "" || !strings.HasPrefix(brief, "/") || strings.ContainsAny(brief, "?#\\") {
		return "", false
	}
	parts := strings.Split(strings.TrimPrefix(brief, "/"), "/")
	switch {
	case len(parts) == 2 && parts[0] == "engagements" && parts[1] != "":
		return brief, true
	case len(parts) == 1 && parts[0] != "" && parts[0] != "engagements":
		return brief, true // legacy briefs are /<handle>
	}
	return "", false
}

// bugcrowdHandleFromBrief derives the stable handle from a briefUrl.
func bugcrowdHandleFromBrief(brief string) (string, bool) {
	path, ok := bugcrowdBriefPath(brief)
	if !ok {
		return "", false
	}
	return path[strings.LastIndex(path, "/")+1:], true
}

// bugcrowdInvitePage is one page of pending invitations.
type bugcrowdInvitePage struct {
	Invites        []json.RawMessage `json:"invites"`
	PaginationMeta struct {
		TotalCount int `json:"totalCount"`
	} `json:"paginationMeta"`
}

// bugcrowdInvite is the invitation fields the listing needs. The shape is the
// HuntDeck hypothesis until an account with a pending invitation is captured;
// anything unexpected fails open (InviteError), never the platform.
type bugcrowdInvite struct {
	ID          string `json:"id"`
	IsPrivate   bool   `json:"isPrivate"`
	IsDemo      bool   `json:"isDemo"`
	TeaserTitle string `json:"teaserTitle"`
	Brief       struct {
		BriefURL string `json:"briefUrl"`
	} `json:"engagementBriefDetails"`
}

// addInvited appends pending invitations the account has not listed yet. Any
// failure sets InviteError and returns the listing unchanged: a wrong invite
// guess must cost the invite list, not every program.
func (c *BugcrowdClient) addInvited(ctx context.Context, programs []Snapshot) []Snapshot {
	have := make(map[string]bool, len(programs))
	for _, p := range programs {
		have[p.Handle] = true
	}
	added := make([]Snapshot, 0)
	total := -1
	for page := 1; page <= bugcrowdMaxInvitePages; page++ {
		var p bugcrowdInvitePage
		requestURI := fmt.Sprintf("/engagements/invites.json?status=pending&page=%d", page)
		if err := c.getJSON(ctx, requestURI, &p); err != nil {
			c.setInviteError(fmt.Errorf("bugcrowd: pending invitations page %d: %w", page, err))
			return programs
		}
		for _, raw := range p.Invites {
			var inv bugcrowdInvite
			if err := json.Unmarshal(raw, &inv); err != nil {
				c.setInviteError(fmt.Errorf("bugcrowd: pending invitations page %d: decode item: %w", page, err))
				return programs
			}
			if inv.IsDemo {
				continue
			}
			handle, ok := bugcrowdHandleFromBrief(inv.Brief.BriefURL)
			if !ok {
				c.setInviteError(fmt.Errorf("bugcrowd: invitation %q has no usable engagementBriefDetails.briefUrl %q", inv.ID, inv.Brief.BriefURL))
				return programs
			}
			if have[handle] {
				continue
			}
			have[handle] = true
			added = append(added, Snapshot{
				Platform:            PlatformBugcrowd,
				Handle:              handle,
				Name:                strings.TrimSpace(inv.TeaserTitle),
				State:               "open",
				Private:             true,
				Invited:             true,
				AccessKnown:         true,
				OffersBountiesKnown: true,
			})
		}
		if total < 0 {
			total = p.PaginationMeta.TotalCount
		}
		if len(p.Invites) == 0 || (total > 0 && page*bugcrowdInvitesPerPage >= total) {
			break
		}
	}
	return append(programs, added...)
}

// FetchProgramStats reads the numbers the program's statistics endpoint exposes.
// Only averagePayout is a stat this codebase has an honest field for; validation
// time and submission counts are not reports or response times and stay unknown.
func (c *BugcrowdClient) FetchProgramStats(ctx context.Context, handle string) (*ProgramStats, BountyTable, error) {
	if strings.TrimSpace(c.APIToken) != "" && strings.TrimSpace(c.Session) == "" {
		// The Hacker API exposes no statistics endpoint. Return a clean empty
		// result so the poller treats stats as unavailable, not as an error.
		return nil, BountyTable{}, nil
	}
	return c.fetchProgramStatsWeb(ctx, handle)
}

func (c *BugcrowdClient) fetchProgramStatsWeb(ctx context.Context, handle string) (*ProgramStats, BountyTable, error) {
	var payload struct {
		AveragePayout *string `json:"averagePayout"`
	}
	requestURI := "/engagements/" + url.PathEscape(handle) + "/statistics"
	if err := c.getJSON(ctx, requestURI, &payload); err != nil {
		return nil, BountyTable{}, err
	}
	stats := &ProgramStats{CapturedAt: c.now()}
	if payload.AveragePayout != nil {
		if v := parseBugcrowdMoney(*payload.AveragePayout); v > 0 {
			stats.AverageBountyLower = v
			stats.AverageBountyUpper = v
		}
	}
	return stats, BountyTable{}, nil
}

// parseBugcrowdMoney reads "$666.17" (or "€500", "1,500") as a number.
func parseBugcrowdMoney(raw string) float64 {
	cleaned := strings.Map(func(r rune) rune {
		switch {
		case r >= '0' && r <= '9', r == '.':
			return r
		case r == ',', r == '$', r == '€', r == '£', r == ' ':
			return -1
		default:
			return -1
		}
	}, raw)
	v, err := strconv.ParseFloat(cleaned, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

// CredentialExpiry reports when the session check said the cookie expires. The
// field is optional: bugcrowd may stop sending secondsRemaining at any time.
func (c *BugcrowdClient) CredentialExpiry() (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.expiry == nil {
		return time.Time{}, false
	}
	return *c.expiry, true
}

// bugcrowdRetryDelay reads a Retry-After header in seconds, capped at 60s. A
// missing or unparseable value means no wait.
func bugcrowdRetryDelay(raw string) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 {
		return 0
	}
	d := time.Duration(n) * time.Second
	if d > 60*time.Second {
		return 60 * time.Second
	}
	return d
}

// sleepContext waits for d unless the context ends first.
func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
