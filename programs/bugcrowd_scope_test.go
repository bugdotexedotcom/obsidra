package programs

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	bcChangelog = `{"changelogs":[
 {"changelogState":null,"changelogShowUrl":"/engagements/acme/changelog/old","publishedAt":"2026-01-01T00:00:00Z"},
 {"changelogState":"Latest","changelogShowUrl":"/engagements/acme/changelog/new","publishedAt":"2026-03-01T00:00:00Z"}],
 "paginationMeta":{"limit":24,"totalCount":2}}`

	bcDocument = `{"isLoggedIn":true,"participation":"open","data":{
 "brief":{"description":"<p>Acme runs things.</p>","targetsOverview":"<h2>Rules</h2><p>Be nice.</p>","additionalInformation":"","safeHarborStatus":{"status":"full"}},
 "scope":[
  {"id":"g1","name":"Primary","inScope":true,"rewardRange":{"p1MaxCents":800000,"p2MaxCents":300000},
   "rewardRangeData":{"1":{"min":3800,"max":8000},"2":{"min":1200,"max":3000}},
   "targets":[
    {"id":"t1","name":"www.acme.test","uri":"https://www.acme.test","category":"website","ipAddress":null,"description":"prod site","engagementBriefTargetGroupTarget":{"id":"gt1"}},
    {"id":"t2","name":"API","uri":"https://api.acme.test","category":"api","engagementBriefTargetGroupTarget":{"id":"gt2"}}
   ]},
  {"id":"g2","name":"Out of scope","inScope":false,"targets":[
    {"id":"t3","name":"old","uri":"https://old.acme.test","category":"website"}]}
 ],
 "engagement":{"state":"in_progress_paused","startsAt":"2026-08-01T00:00:00Z","endsAt":null}}}`
)

func bcScopeRoutes(document string) map[string]string {
	return map[string]string{
		"/engagements/acme/changelog.json":     bcChangelog,
		"/engagements/acme/changelog/new.json": document,
		"/engagements/acme/changelog/old.json": bcDocument,
		"/auth/session":                        bcSessionOK,
	}
}

func TestBugcrowdScopeMapsInScopeTargets(t *testing.T) {
	ts, _ := bugcrowdTestServer(t, bcScopeRoutes(bcDocument))
	items, detail, err := bugcrowdListClient(ts, "").FetchScopesWithDetail(context.Background(), "acme")
	if err != nil {
		t.Fatalf("FetchScopesWithDetail: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("items = %d, want 2 (%+v)", len(items), items)
	}
	byIdent := map[string]ScopeItem{}
	for _, it := range items {
		byIdent[it.Identifier] = it
	}
	site, ok := byIdent["https://www.acme.test"]
	if !ok {
		t.Fatalf("missing website target: %+v", items)
	}
	if site.AssetType != "website" || site.ExternalID != "gt1" || !site.EligibleForSubmission || !site.EligibleForBounty {
		t.Fatalf("website target = %+v", site)
	}
	if site.Instruction != "www.acme.test\n\nprod site" {
		t.Fatalf("instruction = %q", site.Instruction)
	}
	api, ok := byIdent["https://api.acme.test"]
	if !ok || api.AssetType != "api" || api.ExternalID != "gt2" || !api.EligibleForBounty {
		t.Fatalf("api target = %+v", api)
	}
	if detail.BountyFetched != true {
		t.Fatal("a read document must report a bounty read")
	}
}

func TestBugcrowdScopeDropsOutOfScopeGroups(t *testing.T) {
	ts, _ := bugcrowdTestServer(t, bcScopeRoutes(bcDocument))
	items, _, err := bugcrowdListClient(ts, "").FetchScopesWithDetail(context.Background(), "acme")
	if err != nil {
		t.Fatalf("FetchScopesWithDetail: %v", err)
	}
	for _, it := range items {
		if it.Identifier == "https://old.acme.test" {
			t.Fatal("out-of-scope groups must not become scope rows")
		}
	}
}

func TestBugcrowdScopeDedupesInScopeTargets(t *testing.T) {
	const dup = `{"isLoggedIn":true,"participation":"open","data":{
	 "brief":{"description":"","targetsOverview":"","additionalInformation":""},
	 "scope":[
	  {"id":"g1","name":"Primary","inScope":true,"rewardRange":{"p1MaxCents":100},
	   "targets":[{"id":"t1","name":"www","uri":"https://www.acme.test","category":"website","description":"first"}]},
	  {"id":"g2","name":"Also paid","inScope":true,"rewardRangeData":{"1":{"min":10,"max":20}},
	   "targets":[{"id":"t2","name":"www","uri":"https://www.acme.test","category":"website","description":"second"}]}
	 ],
	 "engagement":{"state":"in_progress"}}}`
	ts, _ := bugcrowdTestServer(t, bcScopeRoutes(dup))
	items, _, err := bugcrowdListClient(ts, "").FetchScopesWithDetail(context.Background(), "acme")
	if err != nil {
		t.Fatalf("FetchScopesWithDetail: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("items = %d, want the duplicate collapsed (%+v)", len(items), items)
	}
	if !items[0].EligibleForBounty || items[0].Instruction != "www\n\nfirst" {
		t.Fatalf("collapsed item = %+v, want bounty-eligible with the first instruction", items[0])
	}
}

func TestBugcrowdScopeChangelogPicksLatest(t *testing.T) {
	ts, rec := bugcrowdTestServer(t, bcScopeRoutes(bcDocument))
	if _, _, err := bugcrowdListClient(ts, "").FetchScopesWithDetail(context.Background(), "acme"); err != nil {
		t.Fatalf("FetchScopesWithDetail: %v", err)
	}
	for _, req := range rec.all() {
		if req.Path == "/engagements/acme/changelog/old.json" {
			t.Fatal("the client read the stale document instead of the Latest one")
		}
		if req.Path == "/engagements/acme/changelog/new.json" {
			return
		}
	}
	t.Fatal("the Latest changelog document was never requested")
}

func TestBugcrowdScopeRejectsForeignDocPath(t *testing.T) {
	const foreign = `{"changelogs":[{"changelogState":"Latest","changelogShowUrl":"/engagements/other/changelog/x","publishedAt":"2026-03-01T00:00:00Z"}]}`
	ts, _ := bugcrowdTestServer(t, map[string]string{
		"/engagements/acme/changelog.json": foreign,
	})
	_, _, err := bugcrowdListClient(ts, "").FetchScopesWithDetail(context.Background(), "acme")
	if !errors.Is(err, ErrScopeUnavailable) {
		t.Fatalf("err = %v, want ErrScopeUnavailable", err)
	}
}

func TestBugcrowdScopeLoggedOutDocumentFails(t *testing.T) {
	loggedOut := strings.Replace(bcDocument, `"isLoggedIn":true`, `"isLoggedIn":false`, 1)
	ts, _ := bugcrowdTestServer(t, bcScopeRoutes(loggedOut))
	_, _, err := bugcrowdListClient(ts, "cookie-value").FetchScopesWithDetail(context.Background(), "acme")
	if !errors.Is(err, ErrBugcrowdSessionExpired) {
		t.Fatalf("err = %v, want ErrBugcrowdSessionExpired", err)
	}
}

func bcDocumentServer(sessionStatus int, sessionBody string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch req.URL.Path {
		case "/engagements/acme/changelog.json":
			_, _ = w.Write([]byte(bcChangelog))
		case "/engagements/acme/changelog/new.json":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[{"detail":"Not found","title":"Not found"}]}`))
		case "/auth/session":
			if sessionStatus != http.StatusOK {
				w.WriteHeader(sessionStatus)
			}
			_, _ = w.Write([]byte(sessionBody))
		default:
			http.NotFound(w, req)
		}
	}))
}

func TestBugcrowdScopeDocument404WithLiveSessionIsScopeUnavailable(t *testing.T) {
	ts := bcDocumentServer(http.StatusOK, bcSessionOK)
	t.Cleanup(ts.Close)
	_, _, err := bugcrowdListClient(ts, "cookie-value").FetchScopesWithDetail(context.Background(), "acme")
	if !errors.Is(err, ErrScopeUnavailable) {
		t.Fatalf("err = %v, want ErrScopeUnavailable", err)
	}
	if errors.Is(err, ErrBugcrowdSessionExpired) {
		t.Fatalf("a live session must not be reported as expired: %v", err)
	}
}

func TestBugcrowdScopeDocument404WithDeadSessionIsSessionExpired(t *testing.T) {
	ts := bcDocumentServer(http.StatusForbidden, bcSessionForbidden)
	t.Cleanup(ts.Close)
	_, _, err := bugcrowdListClient(ts, "cookie-value").FetchScopesWithDetail(context.Background(), "acme")
	if !errors.Is(err, ErrBugcrowdSessionExpired) {
		t.Fatalf("err = %v, want ErrBugcrowdSessionExpired", err)
	}
}

func TestBugcrowdDetailMapsStatePolicyAndBounty(t *testing.T) {
	ts, _ := bugcrowdTestServer(t, bcScopeRoutes(bcDocument))
	_, detail, err := bugcrowdListClient(ts, "").FetchScopesWithDetail(context.Background(), "acme")
	if err != nil {
		t.Fatalf("FetchScopesWithDetail: %v", err)
	}
	if detail.SubmissionState != "paused" {
		t.Fatalf("submission state = %q, want paused", detail.SubmissionState)
	}
	if detail.OpenScope == nil || !*detail.OpenScope {
		t.Fatalf("open scope = %v, want true", detail.OpenScope)
	}
	wantStart := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	if detail.StartedAcceptingAt == nil || !detail.StartedAcceptingAt.Equal(wantStart) {
		t.Fatalf("started accepting = %v, want %v", detail.StartedAcceptingAt, wantStart)
	}
	if strings.Contains(detail.Policy, "<") || !strings.Contains(detail.Policy, "Acme runs things.") || !strings.Contains(detail.Policy, "Be nice.") {
		t.Fatalf("policy = %q", detail.Policy)
	}
	if !detail.BountyTable.UseRange || detail.BountyTable.Currency != "USD" {
		t.Fatalf("bounty table = %+v", detail.BountyTable)
	}
	rows := map[string]BountyRow{}
	for _, row := range detail.BountyTable.Rows {
		rows[row.Severity] = row
	}
	p1, ok := rows["P1"]
	if !ok || p1.Min != 3800 || p1.Max != 8000 {
		t.Fatalf("P1 = %+v", p1)
	}
	p2, ok := rows["P2"]
	if !ok || p2.Min != 1200 || p2.Max != 3000 {
		t.Fatalf("P2 = %+v", p2)
	}
}

func TestBugcrowdDetailEmptyRewardsStillFetched(t *testing.T) {
	const noRewards = `{"isLoggedIn":true,"participation":"open","data":{
	 "brief":{"description":"","targetsOverview":"","additionalInformation":""},
	 "scope":[{"id":"g1","name":"Primary","inScope":true,"rewardRangeData":{},
	  "targets":[{"id":"t1","name":"www","uri":"https://www.acme.test","category":"website"}]}],
	 "engagement":{"state":"in_progress"}}}`
	ts, _ := bugcrowdTestServer(t, bcScopeRoutes(noRewards))
	_, detail, err := bugcrowdListClient(ts, "").FetchScopesWithDetail(context.Background(), "acme")
	if err != nil {
		t.Fatalf("FetchScopesWithDetail: %v", err)
	}
	if !detail.BountyFetched {
		t.Fatal("a successful document read must report BountyFetched even with no rewards")
	}
	if len(detail.BountyTable.Rows) != 0 {
		t.Fatalf("rows = %+v, want none", detail.BountyTable.Rows)
	}
}

// TestScopeDocumentAcceptsScalarRewardEntries: a live authenticated document carries
// flat scalars next to the per-severity objects, e.g.
// "rewardRangeData":{"programMax":5000,"1":{"min":100,"max":200}}. Treating the scalar
// as the object type failed the whole decode, so the program's scope was dropped with
// "cannot unmarshal number into ... bugcrowdRewardAmount".
func TestScopeDocumentAcceptsScalarRewardEntries(t *testing.T) {
	doc := `{"data":{"scope":[
	  {"id":"g1","name":"API","inScope":true,
	   "rewardRangeData":{"programMax":5000,"programMin":100,"1":{"min":100,"max":200}},
	   "targets":[{"id":"t1","name":"api.example.com","uri":"api.example.com","category":"website"}]}
	]}}`
	var parsed bugcrowdDocument
	if err := json.Unmarshal([]byte(doc), &parsed); err != nil {
		t.Fatalf("document with scalar reward entries must decode: %v", err)
	}
	if len(parsed.Data.Scope) != 1 {
		t.Fatalf("scope groups = %d, want 1", len(parsed.Data.Scope))
	}
	amounts := parsed.Data.Scope[0].RewardRangeData
	if got := amounts["programMax"].Max; got == nil || *got != 5000 {
		t.Fatalf("programMax = %v, want 5000", got)
	}
	if got := amounts["1"].Max; got == nil || *got != 200 {
		t.Fatalf("severity 1 max = %v, want 200", got)
	}
	if got := amounts["1"].Min; got == nil || *got != 100 {
		t.Fatalf("severity 1 min = %v, want 100", got)
	}
	if len(parsed.Data.Scope[0].Targets) != 1 {
		t.Fatalf("targets must survive the decode: %+v", parsed.Data.Scope[0].Targets)
	}
}
