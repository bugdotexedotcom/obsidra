package programs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	h1TestUser  = "obsidra-test"
	h1TestToken = "hunter2-super-secret-api-token"
)

// h1Recorder records what a test server saw. The handler runs on another
// goroutine, so every read goes through the mutex.
type h1Recorder struct {
	mu      sync.Mutex
	records []h1Recorded
}

type h1Recorded struct {
	Path        string
	URL         string
	Auth        string
	ContentType string
	Query       string
	Username    string
	Password    string
	HasBasic    bool
}

func (r *h1Recorder) add(req *http.Request) {
	record := h1Recorded{
		Path:        req.URL.Path,
		URL:         req.URL.String(),
		Auth:        req.Header.Get("Authorization"),
		ContentType: req.Header.Get("Content-Type"),
	}
	record.Username, record.Password, record.HasBasic = req.BasicAuth()
	if req.Body != nil {
		var payload struct {
			Query string `json:"query"`
		}
		if body, err := io.ReadAll(io.LimitReader(req.Body, 1<<20)); err == nil {
			if json.Unmarshal(body, &payload) == nil {
				record.Query = payload.Query
			}
		}
	}
	r.mu.Lock()
	r.records = append(r.records, record)
	r.mu.Unlock()
}

func (r *h1Recorder) byPath(path string) []h1Recorded {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []h1Recorded
	for _, record := range r.records {
		if record.Path == path {
			out = append(out, record)
		}
	}
	return out
}

func (r *h1Recorder) all() []h1Recorded {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]h1Recorded, len(r.records))
	copy(out, r.records)
	return out
}

// h1TestClient points a client at a test server with the throttle off, so the
// tests are not paced by politeness delays unless they opt in.
func h1TestClient(ts *httptest.Server) *HackerOneClient {
	client := NewHackerOneClient(h1TestUser, h1TestToken)
	client.APIBase = ts.URL + "/v1"
	client.GraphQLURL = ts.URL + "/graphql"
	client.HTTP = ts.Client()
	client.MinInterval = 0
	return client
}

func h1WriteJSON(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()
	// A malformed fixture would otherwise surface as a confusing decode error far
	// away from the constant that caused it.
	if !json.Valid([]byte(body)) {
		t.Errorf("test fixture is not valid JSON: %s", body)
	}
	w.Header().Set("Content-Type", "application/json")
	if _, err := io.WriteString(w, body); err != nil {
		t.Errorf("write response: %v", err)
	}
}

// h1ProgramPage renders one page of the program list. An empty next leaves
// links.next null, which ends pagination.
func h1ProgramPage(id, handle, name, next string) string {
	nextJSON := "null"
	if next != "" {
		nextJSON = fmt.Sprintf("%q", next)
	}
	return fmt.Sprintf(`{"data":[{"id":%q,"type":"program","attributes":{`+
		`"handle":%q,"name":%q,"policy":"&lt;p&gt;Be nice&lt;/p&gt;",`+
		`"submission_state":"open","state":"public_mode",`+
		`"started_accepting_at":"2020-01-02T03:04:05Z",`+
		`"offers_bounties":true,"open_scope":false,`+
		`"allows_bounty_splitting":true,"triage_active":true,`+
		`"bookmarked":false,"fast_payments":true,"gold_standard_safe_harbor":true,`+
		`"number_of_reports_for_user":7,"number_of_valid_reports_for_user":3,`+
		`"bounty_earned_for_user":1234.5}}],"links":{"next":%s}}`,
		id, handle, name, nextJSON)
}

func h1RequireNoToken(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, secret := range []string{h1TestToken, "Basic "} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaks the credential %q: %v", secret, err)
		}
	}
}

func TestHackerOneListProgramsPagination(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/v1/hackers/programs" {
			http.NotFound(w, r)
			return
		}
		if got := r.URL.Query().Get("page[size]"); got != "100" {
			t.Errorf("page size = %q, want 100", got)
		}
		switch r.URL.Query().Get("page[number]") {
		case "":
			// Link to the same host, built from the request host so the test server
			// port matches whatever httptest picked.
			next := fmt.Sprintf("http://%s/v1/hackers/programs?page%%5Bnumber%%5D=2&page%%5Bsize%%5D=100", r.Host)
			h1WriteJSON(t, w, h1ProgramPage("1", "alpha", "Alpha", next))
		case "2":
			// The second page points off-host: the client must stop rather than send
			// the Basic credential to another host.
			h1WriteJSON(t, w, h1ProgramPage("2", "beta", "Beta",
				"https://evil.example/v1/hackers/programs?page%5Bnumber%5D=3"))
		default:
			h1WriteJSON(t, w, h1ProgramPage("3", "gamma", "Gamma", ""))
		}
	}))
	defer ts.Close()

	client := h1TestClient(ts)
	programs, err := client.ListPrograms(context.Background())
	if err != nil {
		t.Fatalf("ListPrograms: %v", err)
	}

	if got := hits.Load(); got != 2 {
		t.Fatalf("requests = %d, want 2 (foreign host link must not be followed)", got)
	}
	if len(programs) != 2 {
		t.Fatalf("programs = %d, want 2", len(programs))
	}
	if programs[0].Handle != "alpha" || programs[1].Handle != "beta" {
		t.Fatalf("handles = %q, %q, want alpha, beta", programs[0].Handle, programs[1].Handle)
	}

	first := programs[0]
	if first.Platform != PlatformHackerOne {
		t.Errorf("platform = %q, want %q", first.Platform, PlatformHackerOne)
	}
	if first.ExternalID != "1" || first.Name != "Alpha" {
		t.Errorf("external id / name = %q / %q, want 1 / Alpha", first.ExternalID, first.Name)
	}
	if first.State != "public_mode" || first.SubmissionState != "open" {
		t.Errorf("state / submission = %q / %q", first.State, first.SubmissionState)
	}
	if !first.OffersBounties || first.OpenScope || first.Private {
		t.Errorf("flags = offers %v open %v private %v, want true false false",
			first.OffersBounties, first.OpenScope, first.Private)
	}
	if first.Policy != "<p>Be nice</p>" {
		t.Errorf("policy = %q, want unescaped HTML", first.Policy)
	}
	wantStart := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if first.StartedAcceptingAt == nil || !first.StartedAcceptingAt.Equal(wantStart) {
		t.Errorf("started accepting = %v, want %v", first.StartedAcceptingAt, wantStart)
	}
	if first.Scopes != nil || first.Stats != nil {
		t.Errorf("list call must not populate scopes or stats")
	}
	if len(first.BountyTable.Rows) != 0 {
		t.Errorf("list call must leave the bounty table empty")
	}
}

func TestHackerOneAuthHeadersAndErrorRedaction(t *testing.T) {
	recorder := &h1Recorder{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.add(r)
		if r.URL.Path == "/graphql" {
			h1WriteJSON(t, w, h1GraphQLStatsOnlyResponse)
			return
		}
		h1WriteJSON(t, w, h1ProgramPage("1", "alpha", "Alpha", ""))
	}))
	defer ts.Close()

	client := h1TestClient(ts)
	if _, err := client.ListPrograms(context.Background()); err != nil {
		t.Fatalf("ListPrograms: %v", err)
	}
	if _, _, err := client.FetchProgramStats(context.Background(), "alpha"); err != nil {
		t.Fatalf("FetchProgramStats: %v", err)
	}

	rest := recorder.byPath("/v1/hackers/programs")
	if len(rest) != 1 {
		t.Fatalf("REST requests = %d, want 1", len(rest))
	}
	if !rest[0].HasBasic || rest[0].Username != h1TestUser || rest[0].Password != h1TestToken {
		t.Fatalf("REST request did not carry the expected Basic auth: %+v", rest[0])
	}

	gql := recorder.byPath("/graphql")
	if len(gql) != 1 {
		t.Fatalf("GraphQL requests = %d, want 1", len(gql))
	}
	if gql[0].Auth != "" {
		t.Fatalf("GraphQL request must be unauthenticated, sent Authorization %q", gql[0].Auth)
	}
	if gql[0].ContentType != "application/json" {
		t.Errorf("GraphQL content type = %q, want application/json", gql[0].ContentType)
	}
	if !strings.Contains(gql[0].Query, `team(handle: "alpha")`) {
		t.Errorf("GraphQL query does not target the handle: %s", gql[0].Query)
	}

	t.Run("unauthorized", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"errors":[{"status":401,"detail":"No credentials were provided."}]}`)
		}))
		defer server.Close()
		_, err := h1TestClient(server).ListPrograms(context.Background())
		h1RequireNoToken(t, err)
		if !strings.Contains(err.Error(), "401") {
			t.Errorf("error = %v, want it to mention the status", err)
		}
	})

	t.Run("server error", func(t *testing.T) {
		restore := hackerOneRetryBase
		hackerOneRetryBase = time.Millisecond
		defer func() { hackerOneRetryBase = restore }()

		var attempts atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"errors":[{"status":500,"detail":"internal error"}]}`)
		}))
		defer server.Close()
		_, err := h1TestClient(server).ListPrograms(context.Background())
		h1RequireNoToken(t, err)
		if !strings.Contains(err.Error(), "500") {
			t.Errorf("error = %v, want it to mention the status", err)
		}
		if got := attempts.Load(); got != hackerOneMaxAttempts {
			t.Errorf("attempts = %d, want %d", got, hackerOneMaxAttempts)
		}
	})
}

func TestHackerOneRetries429(t *testing.T) {
	var attempts atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"errors":[{"status":429,"detail":"slow down"}]}`)
			return
		}
		h1WriteJSON(t, w, h1ProgramPage("1", "alpha", "Alpha", ""))
	}))
	defer ts.Close()

	start := time.Now()
	programs, err := h1TestClient(ts).ListPrograms(context.Background())
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("ListPrograms: %v", err)
	}
	if len(programs) != 1 {
		t.Fatalf("programs = %d, want 1", len(programs))
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("attempts = %d, want 2", got)
	}
	if got := int(attempts.Load()); got > hackerOneMaxAttempts {
		t.Fatalf("attempts = %d, want at most %d", got, hackerOneMaxAttempts)
	}
	// Retry-After: 1 must actually be honoured, not replaced by the 2s default.
	if elapsed < 900*time.Millisecond {
		t.Fatalf("elapsed = %v, want the 1s Retry-After delay to be applied", elapsed)
	}
}

func TestHackerOneFetchScopesMapping(t *testing.T) {
	recorder := &h1Recorder{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.add(r)
		h1WriteJSON(t, w, `{"data":[
			{"id":"77","type":"structured-scope","attributes":{
				"asset_type":"URL","asset_identifier":"https://acme.test/login",
				"eligible_for_bounty":true,"eligible_for_submission":true,
				"instruction":"Use &lt;b&gt;care&lt;/b&gt; &amp; be kind",
				"max_severity":null,
				"created_at":"2021-02-03T04:05:06Z","updated_at":"2022-03-04T05:06:07Z",
				"confidentiality_requirement":"high","integrity_requirement":null,
				"availability_requirement":"none"}},
			{"id":"78","type":"structured-scope","attributes":{
				"asset_type":"WILDCARD","asset_identifier":"*.acme.test",
				"eligible_for_bounty":false,"eligible_for_submission":true,
				"instruction":null,"max_severity":"critical",
				"created_at":null,"updated_at":"2023-04-05T06:07:08Z"}}],
			"links":{"next":null}}`)
	}))
	defer ts.Close()

	scopes, err := h1TestClient(ts).FetchScopes(context.Background(), "acme")
	if err != nil {
		t.Fatalf("FetchScopes: %v", err)
	}
	if got := recorder.byPath("/v1/hackers/programs/acme/structured_scopes"); len(got) != 1 {
		t.Fatalf("scope requests = %d, want 1 on the expected path", len(got))
	}
	if len(scopes) != 2 {
		t.Fatalf("scopes = %d, want 2", len(scopes))
	}

	first := scopes[0]
	if first.ExternalID != "77" || first.AssetType != "URL" || first.Identifier != "https://acme.test/login" {
		t.Errorf("first scope identity = %+v", first)
	}
	if !first.EligibleForBounty || !first.EligibleForSubmission {
		t.Errorf("first scope eligibility = %v/%v, want true/true",
			first.EligibleForBounty, first.EligibleForSubmission)
	}
	if first.Instruction != "Use <b>care</b> & be kind" {
		t.Errorf("instruction = %q, want HTML entities unescaped", first.Instruction)
	}
	if first.MaxSeverity != "" {
		t.Errorf("max severity = %q, want empty for a null value", first.MaxSeverity)
	}
	if want := time.Date(2021, 2, 3, 4, 5, 6, 0, time.UTC); !first.CreatedAt.Equal(want) {
		t.Errorf("created at = %v, want %v", first.CreatedAt, want)
	}
	if want := time.Date(2022, 3, 4, 5, 6, 7, 0, time.UTC); !first.UpdatedAt.Equal(want) {
		t.Errorf("updated at = %v, want %v", first.UpdatedAt, want)
	}

	second := scopes[1]
	if second.MaxSeverity != "critical" {
		t.Errorf("max severity = %q, want critical", second.MaxSeverity)
	}
	if second.Instruction != "" {
		t.Errorf("instruction = %q, want empty for a null value", second.Instruction)
	}
	if !second.CreatedAt.IsZero() {
		t.Errorf("created at = %v, want the zero time for a null value", second.CreatedAt)
	}
}

func TestHackerOneFetchScopesTruncatedAtPlatformLimit(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page[number]") == "100" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"errors":[{"status":400,"title":"Invalid Parameter","detail":"The page parameter exceeds the maximum of 9999 records (page[number]=100 * page[size]=100 = 10000).","source":{"parameter":"page"}}]}`)
			return
		}
		next := fmt.Sprintf("http://%s/v1/hackers/programs/large/structured_scopes?page%%5Bnumber%%5D=100", r.Host)
		h1WriteJSON(t, w, fmt.Sprintf(`{"data":[{"id":"1","attributes":{"asset_type":"URL","asset_identifier":"one.example","eligible_for_bounty":true,"eligible_for_submission":true}}],"links":{"next":%q}}`, next))
	}))
	defer ts.Close()

	scopes, err := h1TestClient(ts).FetchScopes(context.Background(), "large")
	if !errors.Is(err, ErrScopeListingTruncated) {
		t.Fatalf("error = %v, want ErrScopeListingTruncated", err)
	}
	if len(scopes) != 1 || scopes[0].Identifier != "one.example" {
		t.Fatalf("scopes = %+v, want the first page preserved", scopes)
	}
}

// h1GraphQLRangeResponse uses the field names confirmed by introspection: each
// row carries per-severity Int amounts plus a matching *_minimum floor.
const h1GraphQLRangeResponse = `{"data":{"team":{` +
	`"reports_received_last_90_days":1060,"resolved_report_count":1043,` +
	`"average_bounty_lower_amount":500,"average_bounty_upper_amount":574,` +
	`"first_response_time":1.5,"bounty_time":12.25,` +
	`"response_efficiency_percentage":100,` +
	`"last_report_resolved_at":"2026-11-05T11:29:36.490Z","currency":"usd",` +
	`"profile_metrics_snapshot":{` +
	`"report_count_per_severity_critical":21,"report_count_per_severity_high":72,` +
	`"report_count_per_severity_medium":306,"report_count_per_severity_low":386,` +
	`"average_bounty_per_severity_critical":null,"average_bounty_per_severity_high":7117.0,` +
	`"average_bounty_per_severity_medium":1526.0,"average_bounty_per_severity_low":170.0},` +
	`"bounty_table":{"use_range":true,` +
	`"critical_label":"Critical","high_label":"High","medium_label":"Medium","low_label":"Low",` +
	`"bounty_table_rows":{"edges":[` +
	`{"node":{"critical":200000,"critical_minimum":50000,"high":50000,"high_minimum":14000,` +
	`"medium":14000,"medium_minimum":1000,"low":1000,"low_minimum":500}},` +
	`{"node":{"critical":15000,"critical_minimum":null,"high":3000,"high_minimum":null,` +
	`"medium":1000,"medium_minimum":null,"low":200,"low_minimum":100}}]}}}}}`

// h1GraphQLSingleAmountResponse is a program that does not use ranges, so every
// severity is a single amount.
const h1GraphQLSingleAmountResponse = `{"data":{"team":{` +
	`"reports_received_last_90_days":5,"resolved_report_count":4,` +
	`"average_bounty_lower_amount":null,"average_bounty_upper_amount":null,` +
	`"first_response_time":null,"bounty_time":null,` +
	`"response_efficiency_percentage":50,"last_report_resolved_at":null,"currency":"eur",` +
	`"profile_metrics_snapshot":null,"bounty_table":{"use_range":false,` +
	`"critical_label":"","high_label":"High","medium_label":"Medium","low_label":"Low",` +
	`"bounty_table_rows":{"edges":[{"node":{"critical":10000,"critical_minimum":null,` +
	`"high":5000,"high_minimum":null,"medium":2000,"medium_minimum":null,` +
	`"low":250,"low_minimum":null}}]}}}}}`

const h1GraphQLStatsOnlyResponse = `{"data":{"team":{` +
	`"reports_received_last_90_days":42,"resolved_report_count":30,` +
	`"average_bounty_lower_amount":100,"average_bounty_upper_amount":200,` +
	`"first_response_time":0.5,"bounty_time":2.0,` +
	`"response_efficiency_percentage":90,` +
	`"last_report_resolved_at":"2025-01-02T03:04:05Z","currency":"usd",` +
	`"profile_metrics_snapshot":{` +
	`"report_count_per_severity_critical":1,"report_count_per_severity_high":2,` +
	`"report_count_per_severity_medium":3,"report_count_per_severity_low":4,` +
	`"average_bounty_per_severity_critical":10,"average_bounty_per_severity_high":20,` +
	`"average_bounty_per_severity_medium":30,"average_bounty_per_severity_low":40}}}}`

func TestHackerOneFetchProgramStats(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h1WriteJSON(t, w, h1GraphQLRangeResponse)
	}))
	defer ts.Close()

	stats, table, err := h1TestClient(ts).FetchProgramStats(context.Background(), "acme")
	if err != nil {
		t.Fatalf("FetchProgramStats: %v", err)
	}
	if stats == nil {
		t.Fatal("stats = nil, want a value")
	}

	if stats.ReportsReceived90d != 1060 || stats.ResolvedReportCount != 1043 {
		t.Errorf("report counts = %d / %d, want 1060 / 1043", stats.ReportsReceived90d, stats.ResolvedReportCount)
	}
	if stats.AverageBountyLower != 500 || stats.AverageBountyUpper != 574 {
		t.Errorf("average bounty = %v / %v, want 500 / 574", stats.AverageBountyLower, stats.AverageBountyUpper)
	}
	if stats.FirstResponseDays != 1.5 || stats.BountyTimeDays != 12.25 {
		t.Errorf("response times = %v / %v, want 1.5 / 12.25 days", stats.FirstResponseDays, stats.BountyTimeDays)
	}
	if stats.ResponseEfficiencyPct != 100 {
		t.Errorf("response efficiency = %d, want 100", stats.ResponseEfficiencyPct)
	}
	wantResolved := time.Date(2026, 11, 5, 11, 29, 36, 490000000, time.UTC)
	if stats.LastReportResolvedAt == nil || !stats.LastReportResolvedAt.Equal(wantResolved) {
		t.Errorf("last report resolved = %v, want %v", stats.LastReportResolvedAt, wantResolved)
	}
	if stats.CapturedAt.IsZero() || time.Since(stats.CapturedAt) > time.Minute {
		t.Errorf("captured at = %v, want roughly now", stats.CapturedAt)
	}

	if len(stats.SeverityMix) != 4 {
		t.Fatalf("severity mix = %d entries, want 4", len(stats.SeverityMix))
	}
	wantMix := []SeverityStat{
		{Severity: "critical", Reports: 21, AverageBounty: 0},
		{Severity: "high", Reports: 72, AverageBounty: 7117},
		{Severity: "medium", Reports: 306, AverageBounty: 1526},
		{Severity: "low", Reports: 386, AverageBounty: 170},
	}
	for i, want := range wantMix {
		if stats.SeverityMix[i] != want {
			t.Errorf("severity mix[%d] = %+v, want %+v", i, stats.SeverityMix[i], want)
		}
	}

	if table.Currency != "usd" || !table.UseRange {
		t.Errorf("table currency / use range = %q / %v, want usd / true", table.Currency, table.UseRange)
	}
	if len(table.Rows) != 4 {
		t.Fatalf("bounty rows = %d, want 4 (one per severity)", len(table.Rows))
	}
	// The higher reward category wins, so critical is 50000 to 200000.
	wantRows := []BountyRow{
		{Severity: "critical", Range: true, Min: 50000, Max: 200000, Label: "Critical"},
		{Severity: "high", Range: true, Min: 14000, Max: 50000, Label: "High"},
		{Severity: "medium", Range: true, Min: 1000, Max: 14000, Label: "Medium"},
		{Severity: "low", Range: true, Min: 500, Max: 1000, Label: "Low"},
	}
	for i, want := range wantRows {
		if table.Rows[i] != want {
			t.Errorf("bounty row[%d] = %+v, want %+v", i, table.Rows[i], want)
		}
	}

	t.Run("single amounts", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h1WriteJSON(t, w, h1GraphQLSingleAmountResponse)
		}))
		defer server.Close()

		stats, table, err := h1TestClient(server).FetchProgramStats(context.Background(), "acme")
		if err != nil {
			t.Fatalf("FetchProgramStats: %v", err)
		}
		if stats.AverageBountyLower != 0 || stats.FirstResponseDays != 0 {
			t.Errorf("null metrics = %v / %v, want zero values", stats.AverageBountyLower, stats.FirstResponseDays)
		}
		if stats.LastReportResolvedAt != nil {
			t.Errorf("last report resolved = %v, want nil for a null value", stats.LastReportResolvedAt)
		}
		if stats.SeverityMix != nil {
			t.Errorf("severity mix = %+v, want nil when the snapshot is null", stats.SeverityMix)
		}
		if table.Currency != "eur" || table.UseRange {
			t.Errorf("table currency / use range = %q / %v, want eur / false", table.Currency, table.UseRange)
		}
		if len(table.Rows) != 4 {
			t.Fatalf("bounty rows = %d, want 4", len(table.Rows))
		}
		if row := table.Rows[0]; row.Range || row.Amount != 10000 || row.Min != 0 || row.Max != 0 {
			t.Errorf("critical row = %+v, want a single amount of 10000", row)
		}
		if row := table.Rows[3]; row.Range || row.Amount != 250 {
			t.Errorf("low row = %+v, want a single amount of 250", row)
		}
	})
}

func TestHackerOneFetchProgramStatsFallsBack(t *testing.T) {
	recorder := &h1Recorder{}
	var calls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.add(r)
		if calls.Add(1) == 1 {
			h1WriteJSON(t, w, `{"errors":[{"message":"Field 'bounty_table' doesn't exist on type 'Team'"}]}`)
			return
		}
		h1WriteJSON(t, w, h1GraphQLStatsOnlyResponse)
	}))
	defer ts.Close()

	stats, table, err := h1TestClient(ts).FetchProgramStats(context.Background(), "acme")
	if err != nil {
		t.Fatalf("FetchProgramStats: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("GraphQL calls = %d, want 2 (the stats-only retry)", got)
	}

	records := recorder.all()
	if len(records) != 2 {
		t.Fatalf("recorded requests = %d, want 2", len(records))
	}
	if !strings.Contains(records[0].Query, "bounty_table") {
		t.Error("the first query should include the bounty table selection")
	}
	if strings.Contains(records[1].Query, "bounty_table") {
		t.Error("the retry must drop the bounty table selection")
	}

	if stats.ReportsReceived90d != 42 || stats.ResolvedReportCount != 30 {
		t.Errorf("stats = %+v, want the values from the retry", stats)
	}
	if stats.AverageBountyLower != 100 || stats.ResponseEfficiencyPct != 90 {
		t.Errorf("stats = %+v, want the values from the retry", stats)
	}
	if len(stats.SeverityMix) != 4 {
		t.Errorf("severity mix = %d entries, want 4", len(stats.SeverityMix))
	}
	// The retry still selects team.currency, so only the table contents are gone.
	if len(table.Rows) != 0 || table.UseRange {
		t.Errorf("table = %+v, want no rows and no range when the bounty table is not selected", table)
	}
	if table.Currency != "usd" {
		t.Errorf("table currency = %q, want usd from the stats-only selection", table.Currency)
	}
}

func TestHackerOneFetchProgramStatsOutage(t *testing.T) {
	restore := hackerOneRetryBase
	hackerOneRetryBase = time.Millisecond
	defer func() { hackerOneRetryBase = restore }()

	var requests atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, `{"errors":[{"status":502,"detail":"bad gateway"}]}`)
	}))
	defer ts.Close()

	stats, table, err := h1TestClient(ts).FetchProgramStats(context.Background(), "acme")
	if err != nil {
		t.Fatalf("FetchProgramStats: %v, want a nil error for an unavailable public profile", err)
	}
	if stats == nil {
		t.Fatal("stats = nil, want a zero value")
	}
	if stats.ReportsReceived90d != 0 || stats.ResolvedReportCount != 0 ||
		stats.AverageBountyLower != 0 || stats.AverageBountyUpper != 0 ||
		stats.FirstResponseDays != 0 || stats.BountyTimeDays != 0 ||
		stats.ResponseEfficiencyPct != 0 || stats.LastReportResolvedAt != nil ||
		len(stats.SeverityMix) != 0 {
		t.Errorf("stats = %+v, want zero values", stats)
	}
	if table.Currency != "" || table.UseRange || len(table.Rows) != 0 {
		t.Errorf("table = %+v, want the zero value", table)
	}
	if requests.Load() < 2 {
		t.Errorf("requests = %d, want the narrowed query retried", requests.Load())
	}
}

func TestHackerOneVerify(t *testing.T) {
	t.Run("accepted", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, _, ok := r.BasicAuth(); !ok {
				t.Errorf("verify request carried no Basic auth")
			}
			h1WriteJSON(t, w, h1ProgramPage("1", "alpha", "Alpha", ""))
		}))
		defer ts.Close()

		ok, message, err := h1TestClient(ts).Verify(context.Background())
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if !ok {
			t.Fatal("ok = false, want true")
		}
		if !strings.Contains(message, h1TestUser) {
			t.Errorf("message = %q, want it to name the account", message)
		}
		if strings.Contains(message, h1TestToken) {
			t.Errorf("message leaks the token: %q", message)
		}
	})

	t.Run("rejected", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"errors":[{"status":401,"detail":"Invalid API token."}]}`)
		}))
		defer ts.Close()

		ok, message, err := h1TestClient(ts).Verify(context.Background())
		if err != nil {
			t.Fatalf("Verify: %v, want a nil error for a known rejection", err)
		}
		if ok {
			t.Fatal("ok = true, want false")
		}
		if message == "" {
			t.Fatal("message is empty, want an explanation")
		}
		if strings.Contains(message, h1TestToken) {
			t.Errorf("message leaks the token: %q", message)
		}
	})
}

func TestHackerOneRetryDelay(t *testing.T) {
	// The delay is capped and never negative, so a hostile Retry-After cannot
	// stall a poll for hours or retry in a tight loop.
	cases := []struct {
		name       string
		attempt    int
		retryAfter string
		want       time.Duration
	}{
		{"no header first retry", 0, "", 2 * time.Second},
		{"no header second retry", 1, "", 4 * time.Second},
		{"numeric header", 0, "1", time.Second},
		{"numeric header with spaces", 0, " 3 ", 3 * time.Second},
		{"header above the cap", 0, "120", 60 * time.Second},
		{"unparsable header falls back", 0, "Wed, 21 Oct 2015 07:28:00 GMT", 2 * time.Second},
		{"negative header falls back", 0, "-5", 2 * time.Second},
		{"huge attempt is capped", 20, "", 60 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := retryDelay(tc.attempt, tc.retryAfter); got != tc.want {
				t.Fatalf("retryDelay(%d, %q) = %v, want %v", tc.attempt, tc.retryAfter, got, tc.want)
			}
		})
	}
}

func TestHackerOneContextCancellation(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h1WriteJSON(t, w, h1ProgramPage("1", "alpha", "Alpha", ""))
	}))
	defer ts.Close()

	client := h1TestClient(ts)
	// A long interval makes the throttle wait the thing cancellation must break.
	client.MinInterval = 10 * time.Second
	if _, err := client.ListPrograms(context.Background()); err != nil {
		t.Fatalf("warm-up ListPrograms: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	_, err := client.ListPrograms(ctx)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected an error from a cancelled context")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if elapsed > time.Second {
		t.Fatalf("elapsed = %v, want a prompt abort instead of the throttle wait", elapsed)
	}
}

func TestHackerOneThrottle(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h1WriteJSON(t, w, h1ProgramPage("1", "alpha", "Alpha", ""))
	}))
	defer ts.Close()

	client := h1TestClient(ts)
	client.MinInterval = 50 * time.Millisecond

	start := time.Now()
	for i := 0; i < 2; i++ {
		if _, err := client.ListPrograms(context.Background()); err != nil {
			t.Fatalf("ListPrograms: %v", err)
		}
	}
	elapsed := time.Since(start)

	if elapsed < 45*time.Millisecond {
		t.Fatalf("elapsed = %v, want at least one MinInterval of pacing", elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("elapsed = %v, want the throttle to be a pace and not a stall", elapsed)
	}
}
