package programs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testBugcrowdAPIToken = "Token test-id:test-secret"

func bugcrowdAPITestServer(t *testing.T, routes map[string]string, check func(*http.Request)) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if check != nil {
			check(r)
		}
		body, ok := routes[r.URL.RequestURI()]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(ts.Close)
	return ts
}

func bugcrowdAPIClient(ts *httptest.Server) *BugcrowdClient {
	c := NewBugcrowdClient("")
	c.APIToken = testBugcrowdAPIToken
	c.APIBaseURL = ts.URL
	c.HTTP = ts.Client()
	c.MinInterval = 0
	return c
}

func TestBugcrowdAPIListProgramsPaginatesAndMapsEngagements(t *testing.T) {
	var authSeen []string
	ts := bugcrowdAPITestServer(t, map[string]string{
		"/v1/engagements?limit=100&offset=0": `{"data":[
			{"id":"eng-1","type":"engagement","attributes":{"code":"acme","state":"in_progress","starts_at":"2026-08-01T00:00:00Z","ends_at":null,"archived_at":null,"name":"Acme","engagement_type":"Bug Bounty","is_demo":false}},
			{"id":"demo-1","type":"engagement","attributes":{"code":"demo","state":"in_progress","name":"Demo","engagement_type":"Bug Bounty","is_demo":true}}
		],"pagination":{"offset":0,"limit":100,"total_count":3,"has_more":true}}`,
		"/v1/engagements?limit=100&offset=2": `{"data":[
			{"id":"eng-2","type":"engagement","attributes":{"code":"open-vdp","state":"in_progress_paused","starts_at":null,"ends_at":null,"archived_at":null,"name":"Open VDP","engagement_type":"Vulnerability Disclosure","is_demo":false}}
		],"pagination":{"offset":2,"limit":100,"total_count":3,"has_more":false}}`,
	}, func(r *http.Request) {
		authSeen = append(authSeen, r.Header.Get("Authorization"))
	})

	got, err := bugcrowdAPIClient(ts).ListPrograms(context.Background())
	if err != nil {
		t.Fatalf("ListPrograms: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("programs = %d, want 2 (demo excluded): %+v", len(got), got)
	}
	byHandle := map[string]Snapshot{}
	for _, p := range got {
		byHandle[p.Handle] = p
	}
	acme := byHandle["acme"]
	if acme.ExternalID != "eng-1" || acme.Name != "Acme" || !acme.OffersBounties || !acme.OffersBountiesKnown {
		t.Fatalf("acme = %+v", acme)
	}
	if acme.StartedAcceptingAt == nil || !acme.StartedAcceptingAt.Equal(time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("acme starts_at = %v", acme.StartedAcceptingAt)
	}
	if acme.AccessKnown {
		t.Fatal("Hacker API does not expose private/invited flags; AccessKnown must be false")
	}
	vdp := byHandle["open-vdp"]
	if vdp.SubmissionState != "paused" || vdp.OffersBounties || !vdp.OffersBountiesKnown {
		t.Fatalf("open-vdp = %+v", vdp)
	}
	for _, h := range authSeen {
		if h != testBugcrowdAPIToken {
			t.Fatalf("Authorization = %q, want %q", h, testBugcrowdAPIToken)
		}
	}
}

func TestBugcrowdAPIScopeDetailMapsPolicyBountyAndIdentity(t *testing.T) {
	eng := `{"id":"eng-1","type":"engagement","attributes":{"code":"acme","state":"in_progress","starts_at":"2026-08-01T00:00:00Z","name":"Acme","engagement_type":"Bug Bounty","is_demo":false}}`
	scope := `{"engagement_id":"eng-1","vrt_version":"1.19.1","last_updated_at":"2026-11-01T00:00:00Z","in_scope":[
		{"id":"t1","type":"android","value":"Acme Android","description":null,"target_group_name":"Primary","target_group_description":"","categories":["Android"],"reward_range":{"p1":{"min_cents":100000,"max_cents":500000},"p2":{"min_cents":50000,"max_cents":100000},"p3":{"min_cents":null,"max_cents":null},"p4":{"min_cents":null,"max_cents":null},"p5":{"min_cents":null,"max_cents":null}}},
		{"id":"t2","type":"website","value":"acme.example","description":null,"target_group_name":"Primary","target_group_description":"","categories":[],"reward_range":{"p1":{"min_cents":100000,"max_cents":500000},"p2":{"min_cents":50000,"max_cents":100000},"p3":{"min_cents":null,"max_cents":null},"p4":{"min_cents":null,"max_cents":null},"p5":{"min_cents":null,"max_cents":null}}}
	],"out_of_scope":[]}`
	brief := `{"engagement_id":"eng-1","version_id":"v1","published_at":"2026-11-02T00:00:00Z","name":"Acme","description":"##Scope\nTest [the app](https://acme.example).","targets_overview":"Be nice.","additional_information":""}`
	ts := bugcrowdAPITestServer(t, map[string]string{
		"/v1/engagements?limit=100&offset=0": `{"data":[` + eng + `],"pagination":{"offset":0,"limit":100,"total_count":1,"has_more":false}}`,
		"/v1/engagements/eng-1/scope":        scope,
		"/v1/engagements/eng-1/brief":        brief,
	}, nil)
	c := bugcrowdAPIClient(ts)
	// Seed the engagement cache the same way ListPrograms does.
	if _, err := c.ListPrograms(context.Background()); err != nil {
		t.Fatal(err)
	}
	items, detail, err := c.FetchScopesWithDetail(context.Background(), "acme")
	if err != nil {
		t.Fatalf("FetchScopesWithDetail: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("items = %d, want 2", len(items))
	}
	byType := map[string]ScopeItem{}
	for _, it := range items {
		byType[it.AssetType] = it
	}
	android := byType["android"]
	if android.Identifier != "Acme Android" || !android.EligibleForBounty || !android.EligibleForSubmission {
		t.Fatalf("android item = %+v", android)
	}
	if !detail.PolicyFetched || !strings.Contains(detail.Policy, "Scope Test the app .") || strings.Contains(detail.Policy, "##") {
		t.Fatalf("policy = %q", detail.Policy)
	}
	if !detail.BountyFetched || len(detail.BountyTable.Rows) != 2 {
		t.Fatalf("bounty table = %+v", detail.BountyTable)
	}
	if detail.BountyTable.Rows[0].Severity != "P1" || detail.BountyTable.Rows[0].Min != 1000 || detail.BountyTable.Rows[0].Max != 5000 {
		t.Fatalf("P1 row = %+v", detail.BountyTable.Rows[0])
	}
	if detail.OffersBounties == nil || !*detail.OffersBounties {
		t.Fatalf("offers_bounties = %v, want true", detail.OffersBounties)
	}
	if detail.SubmissionState != "open" || detail.StartedAcceptingAt == nil {
		t.Fatalf("state/start = %q / %v", detail.SubmissionState, detail.StartedAcceptingAt)
	}
	if detail.LastChangedAt == nil || !detail.LastChangedAt.Equal(time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("last changed = %v", detail.LastChangedAt)
	}
}

func TestReconcileBugcrowdAPIScopesPreservesLegacyURIs(t *testing.T) {
	stored := []StoredScope{
		{ID: 1, Item: ScopeItem{AssetType: "android", Identifier: "https://play.google.com/store/apps/details?id=com.acme", Instruction: "Acme Android"}},
		{ID: 2, Item: ScopeItem{AssetType: "api", Identifier: "https://api.acme.example/", Instruction: "Acme API"}},
		{ID: 3, Item: ScopeItem{AssetType: "other", Identifier: "Acme VPN servers"}},
	}
	incoming := []ScopeItem{
		{AssetType: "android", Identifier: "Acme Android"},
		{AssetType: "api", Identifier: "Acme API"},
		{AssetType: "other", Identifier: "Acme VPN servers"},
		{AssetType: "website", Identifier: "new.acme.example"},
	}
	got := ReconcileBugcrowdAPIScopes(incoming, stored)
	if got[0].Identifier != "https://play.google.com/store/apps/details?id=com.acme" || got[0].Instruction != "Acme Android" {
		t.Fatalf("android = %+v", got[0])
	}
	if got[1].Identifier != "https://api.acme.example/" || got[1].Instruction != "Acme API" {
		t.Fatalf("api = %+v", got[1])
	}
	if got[2].Identifier != "Acme VPN servers" {
		t.Fatalf("other = %+v", got[2])
	}
	if got[3].Identifier != "new.acme.example" {
		t.Fatalf("new target identity should stay as the API value: %+v", got[3])
	}
}

func TestBugcrowdAPIErrorDoesNotLeakToken(t *testing.T) {
	const secret = "super-secret-api-token"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errors":[{"code":"invalid_token","detail":"bad token"}]}`))
	}))
	defer ts.Close()
	c := bugcrowdAPIClient(ts)
	c.APIToken = secret
	_, err := c.ListPrograms(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaks token: %v", err)
	}
}

func TestNormalizeBugcrowdAPIToken(t *testing.T) {
	cases := map[string]string{
		"id:secret":           "Token id:secret",
		"Token id:secret":     "Token id:secret",
		"  Token id:secret  ": "Token id:secret",
		"":                    "",
	}
	for in, want := range cases {
		got, err := NormalizeBugcrowdAPIToken(in)
		if err != nil || got != want {
			t.Fatalf("NormalizeBugcrowdAPIToken(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := NormalizeBugcrowdAPIToken("bad\r\nvalue"); err == nil {
		t.Fatal("control characters must be rejected")
	}
}

func TestMarkdownToPlainMatchesLegacyPolicyShape(t *testing.T) {
	raw := "##Access:\n\nTest [the app] (https://acme.example).\n\n- one\n- two\n\n| A | B |\n|---|---|\n| 1 | 2 |\n\n-----\n\n**Bold**"
	got := markdownToPlain(raw)
	want := "Access: Test the app . one two A B 1 2 Bold"
	if got != want {
		t.Fatalf("markdownToPlain = %q, want %q", got, want)
	}
}

func TestBugcrowdAPIScopeKeepsExplicitBugBountyWhenRangesHidden(t *testing.T) {
	eng := `{"id":"eng-1","type":"engagement","attributes":{"code":"managed","state":"in_progress","name":"Managed","engagement_type":"Bug Bounty","is_demo":false}}`
	scope := `{"engagement_id":"eng-1","vrt_version":"1.19.1","last_updated_at":"2026-11-01T00:00:00Z","in_scope":[
		{"id":"t1","type":"website","value":"managed.example","description":null,"target_group_name":"Primary","target_group_description":"","categories":[],"reward_range":null}
	],"out_of_scope":[]}`
	brief := `{"engagement_id":"eng-1","version_id":"v1","published_at":"2026-11-02T00:00:00Z","name":"Managed","description":"","targets_overview":"","additional_information":""}`
	ts := bugcrowdAPITestServer(t, map[string]string{
		"/v1/engagements?limit=100&offset=0": `{"data":[` + eng + `],"pagination":{"offset":0,"limit":100,"total_count":1,"has_more":false}}`,
		"/v1/engagements/eng-1/scope":        scope,
		"/v1/engagements/eng-1/brief":        brief,
	}, nil)
	c := bugcrowdAPIClient(ts)
	if _, err := c.ListPrograms(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, detail, err := c.FetchScopesWithDetail(context.Background(), "managed")
	if err != nil {
		t.Fatalf("FetchScopesWithDetail: %v", err)
	}
	if detail.OffersBounties == nil || !*detail.OffersBounties {
		t.Fatalf("offers_bounties = %v, want true from explicit Bug Bounty type", detail.OffersBounties)
	}
}
