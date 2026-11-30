package recon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"obsidra/db"
)

const (
	waybackPageOne = `[["urlkey","timestamp","original","mimetype","statuscode","digest","length"],
["test,example)/app.js","20261119010102","/app.js","application/javascript","200","WB-ONE","42"],
["invalid,evil)/off.js","20261119010103","https://example.test.evil.invalid/off.js","application/javascript","200","WB-OFF","43"]]`
	waybackPageTwo = `[["urlkey","timestamp","original","mimetype","statuscode","digest","length"],
["test,example)/main.js","20261119010104","https://EXAMPLE.test:443/a/../main.js?x=1#fragment","application/javascript","200","WB-TWO","44"]]`
	commonCrawlPageOne = "{\"urlkey\":\"test,example)/app.js\",\"timestamp\":\"20261119010102\",\"url\":\"/app.js\",\"mime\":\"application/javascript\",\"mime-detected\":\"application/javascript\",\"status\":\"200\",\"digest\":\"CC-ONE\",\"length\":\"42\",\"offset\":\"10\",\"filename\":\"crawl-one.warc.gz\"}\n" +
		"{\"urlkey\":\"invalid,evil)/off.js\",\"timestamp\":\"20261119010103\",\"url\":\"https://example.test.evil.invalid/off.js\",\"mime\":\"application/javascript\",\"mime-detected\":\"application/javascript\",\"status\":\"200\",\"digest\":\"CC-OFF\",\"length\":\"43\",\"offset\":\"11\",\"filename\":\"crawl-one.warc.gz\"}\n"
	commonCrawlPageTwo = "{\"urlkey\":\"test,example)/main.js\",\"timestamp\":\"20261119010104\",\"url\":\"https://EXAMPLE.test:443/a/../main.js?x=1#fragment\",\"mime\":\"application/javascript\",\"mime-detected\":\"application/javascript\",\"status\":\"200\",\"digest\":\"CC-TWO\",\"length\":\"44\",\"offset\":\"12\",\"filename\":\"crawl-two.warc.gz\"}\n"
)

type sourceFixture struct {
	db     *db.DB
	store  *db.ReconStore
	taskID *int64
}

func newSourceFixture(t *testing.T) sourceFixture {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("isolated recon PostgreSQL is not configured: %v", err)
	}
	database, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("open isolated recon PostgreSQL: %v", err)
	}
	task, err := database.CreateTask("recon source test", "hermetic source fixtures", nil, 0, 0)
	if err != nil {
		database.Close()
		t.Fatalf("create recon source task: %v", err)
	}
	t.Cleanup(func() {
		_ = database.DeleteTask(task.ID)
		_ = database.Close()
	})
	return sourceFixture{db: database, store: database.Recon(), taskID: &task.ID}
}

func newFixtureRunner(store *db.ReconStore, client *http.Client, waybackURL, commonCrawlURL string) *Runner {
	return New(Options{
		Store: store, Client: client,
		WaybackBaseURL: waybackURL, CommonCrawlBaseURL: commonCrawlURL,
	})
}

func sourceObservations(t *testing.T, store *db.ReconStore, taskID *int64) []db.Observation {
	t.Helper()
	rows, err := store.ListObservations(taskID, "endpoint")
	if err != nil {
		t.Fatalf("list source observations: %v", err)
	}
	return rows
}

func TestReconSourceRawFixturesExactHostAndPagination(t *testing.T) {
	tests := []struct {
		name       string
		source     string
		pageOne    string
		pageTwo    string
		wantDigest []string
	}{
		{name: "wayback raw array", source: "wayback", pageOne: waybackPageOne, pageTwo: waybackPageTwo, wantDigest: []string{"WB-ONE", "WB-TWO"}},
		{name: "common crawl raw ndjson", source: "commoncrawl", pageOne: commonCrawlPageOne, pageTwo: commonCrawlPageTwo, wantDigest: []string{"CC-ONE", "CC-TWO"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newSourceFixture(t)
			var mu sync.Mutex
			var pages []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				query := r.URL.Query()
				if got := query.Get("url"); got != "example.test/*" {
					t.Errorf("upstream target query = %q, want exact-host wildcard", got)
				}
				if got := query.Get("pageSize"); got != "2" {
					t.Errorf("upstream pageSize = %q, want 2", got)
				}
				if got := query.Get("output"); got != "json" {
					t.Errorf("upstream output = %q, want json", got)
				}
				page := query.Get("page")
				mu.Lock()
				pages = append(pages, page)
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				switch page {
				case "":
					_, _ = io.WriteString(w, tc.pageOne)
				case "1":
					_, _ = io.WriteString(w, tc.pageTwo)
				default:
					http.Error(w, "unexpected secret page", http.StatusBadRequest)
				}
			}))
			defer server.Close()
			runner := newFixtureRunner(fixture.store, server.Client(), server.URL, server.URL)
			run, err := runner.Run(t.Context(), tc.source, Request{TaskID: fixture.taskID, Target: "https://Example.test/root/", PageSize: 2})
			if err != nil {
				t.Fatalf("run %s raw fixture: %v", tc.source, err)
			}
			if run.Status != "done" || run.Target != "example.test" || run.FinishedAt == nil || len(run.Cursor) != 0 {
				t.Fatalf("unexpected terminal run metadata: %+v", run)
			}
			if run.Counts["pages"] != float64(2) || run.Counts["records"] != float64(3) || run.Counts["accepted"] != float64(2) {
				t.Fatalf("unexpected page/count checkpoint: %+v", run.Counts)
			}
			if len(pages) != 2 || pages[0] != "" || pages[1] != "1" {
				t.Fatalf("first/next cursor ownership = %v, want [empty 1]", pages)
			}
			rows := sourceObservations(t, fixture.store, fixture.taskID)
			if len(rows) != 2 {
				t.Fatalf("observations = %d, want 2: %+v", len(rows), rows)
			}
			wantURLs := []string{"https://example.test/app.js", "https://example.test/main.js?x=1"}
			for i, row := range rows {
				if row.Canonical != wantURLs[i] || row.Kind != "endpoint" || row.Method != "" || row.TaskID == nil || *row.TaskID != *fixture.taskID {
					t.Errorf("normalized observation %d = %+v", i, row)
				}
				if row.Attributes["url"] != wantURLs[i] || row.Attributes["digest"] != tc.wantDigest[i] || row.Attributes["timestamp"] == "" || row.Attributes["mime"] != "application/javascript" {
					t.Errorf("public CDX metadata %d = %+v", i, row.Attributes)
				}
				if row.SeenCount != 1 || len(row.Sources) != 1 || row.Sources[0]["source"] != tc.source || row.Sources[0]["digest"] != tc.wantDigest[i] {
					t.Errorf("provider identity/evidence %d = %+v", i, row.Sources)
				}
				if row.PromotedAssetID != nil {
					t.Errorf("source unexpectedly promoted observation %d", i)
				}
			}
		})
	}
}

func TestReconReplayDoesNotInflateSeenCount(t *testing.T) {
	fixture := newSourceFixture(t)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `[["timestamp","original","mimetype","statuscode","digest"],["20261119010102","https://example.test/replay.js","application/javascript","200","REPLAY"]]`)
	}))
	defer server.Close()
	request := Request{TaskID: fixture.taskID, Target: "example.test", PageSize: 10}
	first, err := newFixtureRunner(fixture.store, server.Client(), server.URL, "").Run(t.Context(), "wayback", request)
	if err != nil || first.Status != "done" {
		t.Fatalf("first replay run = %+v, %v", first, err)
	}
	second, err := newFixtureRunner(fixture.store, server.Client(), server.URL, "").Run(t.Context(), "wayback", request)
	if err != nil || second.Status != "done" || second.ID == first.ID {
		t.Fatalf("second replay run = %+v, %v", second, err)
	}
	rows := sourceObservations(t, fixture.store, fixture.taskID)
	if len(rows) != 1 || rows[0].SeenCount != 1 || len(rows[0].Sources) != 1 {
		t.Fatalf("committed page replay inflated evidence: %+v", rows)
	}
	if requests.Load() != 2 {
		t.Fatalf("replay requests = %d, want 2", requests.Load())
	}
}

func TestReconResumeContinuesCommittedNextCursor(t *testing.T) {
	fixture := newSourceFixture(t)
	firstServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("page") == "" {
			_, _ = io.WriteString(w, `[["timestamp","original","mimetype","statuscode","digest"],["20261119010102","/committed.js","application/javascript","200","COMMITTED"]]`)
			return
		}
		_, _ = io.WriteString(w, `[["timestamp","original"`)
	}))
	defer firstServer.Close()
	request := Request{TaskID: fixture.taskID, Target: "example.test", PageSize: 1, Resume: true}
	first, err := newFixtureRunner(fixture.store, firstServer.Client(), firstServer.URL, "").Run(t.Context(), "wayback", request)
	if err == nil || first.Status != "failed" || first.Cursor["page"] != "1" {
		t.Fatalf("interrupted first runner = %+v, %v", first, err)
	}
	rows := sourceObservations(t, fixture.store, fixture.taskID)
	if len(rows) != 1 || rows[0].Canonical != "https://example.test/committed.js" || rows[0].SeenCount != 1 {
		t.Fatalf("first committed page was not retained: %+v", rows)
	}

	var secondRequests []string
	secondServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		secondRequests = append(secondRequests, page)
		w.Header().Set("Content-Type", "application/json")
		switch page {
		case "1":
			_, _ = io.WriteString(w, `[["timestamp","original","mimetype","statuscode","digest"],["20261119010103","https://example.test/resumed.js","application/javascript","200","RESUMED"]]`)
		case "2":
			_, _ = io.WriteString(w, `[["timestamp","original","mimetype","statuscode","digest"]]`)
		default:
			http.Error(w, "restarted runner requested an old page", http.StatusConflict)
		}
	}))
	defer secondServer.Close()
	second, err := newFixtureRunner(fixture.store, secondServer.Client(), secondServer.URL, "").Run(t.Context(), "wayback", request)
	if err != nil || second.Status != "done" || second.ID == first.ID || len(second.Cursor) != 0 {
		t.Fatalf("resumed runner = %+v, %v", second, err)
	}
	if len(secondRequests) != 2 || secondRequests[0] != "1" || secondRequests[1] != "2" {
		t.Fatalf("restart requested pages %v, want persisted next page 1 and its terminal successor", secondRequests)
	}
	rows = sourceObservations(t, fixture.store, fixture.taskID)
	if len(rows) != 2 {
		t.Fatalf("restart observations = %+v", rows)
	}
	for _, row := range rows {
		if row.SeenCount != 1 {
			t.Errorf("restart inflated seen_count for %s: %+v", row.Canonical, row)
		}
	}
}

func TestReconCommitBatchFailureDoesNotAdvanceCursor(t *testing.T) {
	fixture := newSourceFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current, err := fixture.store.Current(fixture.taskID, "wayback", "example.test")
		if err != nil || current == nil {
			t.Errorf("read active run before forced commit failure: %+v, %v", current, err)
		} else {
			current.Status = "failed"
			current.LastError = "fixture finished run"
			if err := fixture.store.Finish(*current); err != nil {
				t.Errorf("force CommitBatch failure: %v", err)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `[["timestamp","original","mimetype","statuscode","digest"],["20261119010102","/must-rollback.js","application/javascript","200","ROLLBACK-SECRET"]]`)
	}))
	defer server.Close()
	run, err := newFixtureRunner(fixture.store, server.Client(), server.URL, "").Run(t.Context(), "wayback", Request{TaskID: fixture.taskID, Target: "example.test", PageSize: 10})
	if err == nil || run.Status != "failed" {
		t.Fatalf("CommitBatch failure run = %+v, %v", run, err)
	}
	current, currentErr := fixture.store.Current(fixture.taskID, "wayback", "example.test")
	if currentErr != nil || current == nil {
		t.Fatalf("read rolled-back checkpoint: %+v, %v", current, currentErr)
	}
	if len(current.Cursor) != 0 || len(sourceObservations(t, fixture.store, fixture.taskID)) != 0 {
		t.Fatalf("failed CommitBatch moved cursor or wrote evidence: run=%+v observations=%+v", current, sourceObservations(t, fixture.store, fixture.taskID))
	}
	if strings.Contains(err.Error(), "ROLLBACK-SECRET") || strings.Contains(run.LastError, "ROLLBACK-SECRET") {
		t.Fatalf("commit failure echoed source evidence: err=%v run=%+v", err, run)
	}
}

func TestReconSourceErrorsAreExplicitAndSafe(t *testing.T) {
	tests := []struct {
		name       string
		source     string
		status     int
		body       string
		wantStatus string
	}{
		{name: "401", source: "wayback", status: http.StatusUnauthorized, body: `{"error":"frontier-response-secret"}`, wantStatus: "401"},
		{name: "429", source: "wayback", status: http.StatusTooManyRequests, body: `rate limited frontier-response-secret`, wantStatus: "429"},
		{name: "5xx", source: "commoncrawl", status: http.StatusServiceUnavailable, body: `frontier-response-secret`, wantStatus: "503"},
		{name: "malformed wayback", source: "wayback", status: http.StatusOK, body: `{"unexpected":true}`, wantStatus: "malformed"},
		{name: "truncated wayback", source: "wayback", status: http.StatusOK, body: `[["timestamp","original"`, wantStatus: "malformed"},
		{name: "malformed common crawl", source: "commoncrawl", status: http.StatusOK, body: `{"timestamp":"20261119010102"}`, wantStatus: "malformed"},
		{name: "truncated common crawl", source: "commoncrawl", status: http.StatusOK, body: `{"timestamp":"20261119010102","url":"/missing-end.js"`, wantStatus: "malformed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newSourceFixture(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()
			base := server.URL + "/cdx?api_key=frontier-config-secret"
			run, err := newFixtureRunner(fixture.store, server.Client(), base, base).Run(t.Context(), tc.source, Request{TaskID: fixture.taskID, Target: "example.test", PageSize: 10})
			if err == nil || run.Status != "failed" || run.FinishedAt == nil || run.LastError == "" {
				t.Fatalf("unsafe/incorrect source error state: run=%+v err=%v", run, err)
			}
			if !strings.Contains(run.LastError, tc.wantStatus) {
				t.Errorf("LastError = %q, want explicit %s state", run.LastError, tc.wantStatus)
			}
			for _, secret := range []string{"frontier-response-secret", "frontier-config-secret"} {
				if strings.Contains(err.Error(), secret) || strings.Contains(run.LastError, secret) {
					t.Errorf("source error echoed %q: err=%v run=%+v", secret, err, run)
				}
			}
			if len(sourceObservations(t, fixture.store, fixture.taskID)) != 0 {
				t.Fatal("failed response was persisted as observations")
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestReconSourceConfigurationFailureAndUnknownSourceDoZeroNetwork(t *testing.T) {
	fixture := newSourceFixture(t)
	var requests atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		requests.Add(1)
		return nil, errors.New("network must not be called")
	})}
	tests := []struct {
		name   string
		source string
		target string
		opts   Options
	}{
		{name: "invalid wayback base URL", source: "wayback", target: "example.test", opts: Options{Store: fixture.store, Client: client, WaybackBaseURL: "://frontier-config-secret"}},
		{name: "invalid common crawl scheme", source: "commoncrawl", target: "example.test", opts: Options{Store: fixture.store, Client: client, CommonCrawlBaseURL: "ftp://example.invalid/cdx"}},
		{name: "target credentials", source: "wayback", target: "https://user:frontier-target-secret@example.test/", opts: Options{Store: fixture.store, Client: client, WaybackBaseURL: "http://archive.invalid/cdx"}},
		{name: "missing store", source: "wayback", target: "example.test", opts: Options{Client: client, WaybackBaseURL: "http://archive.invalid/cdx"}},
		{name: "unknown source", source: "unknown", target: "example.test", opts: Options{Store: fixture.store, Client: client, WaybackBaseURL: "http://archive.invalid/cdx", CommonCrawlBaseURL: "http://crawl.invalid/cdx"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			run, err := New(tc.opts).Run(t.Context(), tc.source, Request{TaskID: fixture.taskID, Target: tc.target, PageSize: 10})
			if err == nil || run.ID != 0 {
				t.Fatalf("configuration failure returned run=%+v err=%v", run, err)
			}
			for _, secret := range []string{"frontier-config-secret", "frontier-target-secret"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("configuration error echoed %q: %v", secret, err)
				}
			}
		})
	}
	if requests.Load() != 0 {
		t.Fatalf("configuration failures performed %d network requests", requests.Load())
	}
	for _, source := range []string{"wayback", "commoncrawl"} {
		current, err := fixture.store.Current(fixture.taskID, source, "example.test")
		if err != nil || current != nil {
			t.Errorf("configuration failure persisted %s run: %+v, %v", source, current, err)
		}
	}
}

func TestReconSourceRefusesCrossHostRedirect(t *testing.T) {
	fixture := newSourceFixture(t)
	var redirectedRequests atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectedRequests.Add(1)
		_, _ = io.WriteString(w, waybackPageTwo)
	}))
	defer other.Close()
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/landing?token=frontier-redirect-secret", http.StatusFound)
	}))
	defer archive.Close()
	run, err := newFixtureRunner(fixture.store, archive.Client(), archive.URL, "").Run(t.Context(), "wayback", Request{TaskID: fixture.taskID, Target: "example.test", PageSize: 10})
	if err == nil || run.Status != "failed" {
		t.Fatalf("cross-host redirect run = %+v, %v", run, err)
	}
	if redirectedRequests.Load() != 0 {
		t.Fatalf("cross-host redirect was followed %d times", redirectedRequests.Load())
	}
	if strings.Contains(err.Error(), "frontier-redirect-secret") || strings.Contains(run.LastError, "frontier-redirect-secret") {
		t.Fatalf("redirect error echoed URL credentials: %v / %+v", err, run)
	}
}

func TestReconSourceBoundsBodyAndHonorsCancellation(t *testing.T) {
	t.Run("oversized response", func(t *testing.T) {
		fixture := newSourceFixture(t)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, strings.Repeat(" ", maxCDXBodyBytes+1))
		}))
		defer server.Close()
		run, err := newFixtureRunner(fixture.store, server.Client(), server.URL, "").Run(t.Context(), "wayback", Request{TaskID: fixture.taskID, Target: "example.test", PageSize: 10})
		if err == nil || run.Status != "failed" || !strings.Contains(run.LastError, "too large") {
			t.Fatalf("oversized response run = %+v, %v", run, err)
		}
	})
	t.Run("canceled before request", func(t *testing.T) {
		fixture := newSourceFixture(t)
		var requests atomic.Int32
		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			requests.Add(1)
			return nil, context.Canceled
		})}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		run, err := newFixtureRunner(fixture.store, client, "http://archive.invalid/cdx", "").Run(ctx, "wayback", Request{TaskID: fixture.taskID, Target: "example.test", PageSize: 10})
		if !errors.Is(err, context.Canceled) || run.Status != "failed" {
			t.Fatalf("canceled run = %+v, %v", run, err)
		}
		if requests.Load() != 0 {
			t.Fatalf("pre-canceled request reached transport %d times", requests.Load())
		}
	})
}

func TestReconCursorRejectsMalformedPersistedPageBeforeNetwork(t *testing.T) {
	fixture := newSourceFixture(t)
	target := "cursor-" + strconv.FormatInt(*fixture.taskID, 10) + ".example.test"
	run, err := fixture.store.Start(db.ReconRun{TaskID: fixture.taskID, Source: "wayback", Target: target, Cursor: map[string]any{"page": "-2"}})
	if err != nil {
		t.Fatal(err)
	}
	run.Status = "failed"
	if err := fixture.store.Finish(run); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		requests.Add(1)
		return nil, fmt.Errorf("unexpected request")
	})}
	resumed, err := newFixtureRunner(fixture.store, client, "http://archive.invalid/cdx?token=frontier-cursor-secret", "").Run(t.Context(), "wayback", Request{TaskID: fixture.taskID, Target: target, Resume: true})
	if err == nil || resumed.Status != "failed" || !strings.Contains(err.Error(), "cursor") {
		t.Fatalf("malformed cursor run = %+v, %v", resumed, err)
	}
	if requests.Load() != 0 {
		t.Fatalf("malformed cursor caused %d requests", requests.Load())
	}
}

// The archive providers count pageSize in index BLOCKS, not records, so the page
// after the last one is answered with HTTP 400 rather than an empty body. A run
// used to treat that as a failure: it kept the data it had committed but recorded
// the run as failed, and a resume hit the same 400 forever - so every host with at
// least page_size captures could never be swept past its first page. Measured
// against the live services before this fix.
func TestReconPastTheEndPageEndsTheRunSuccessfully(t *testing.T) {
	fixture := newSourceFixture(t)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Query().Get("page") != "" {
			// The provider's shape for "no such page": 400 with a message body.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"message":"Page 1 invalid: First Page is 0, Last Page is 0"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		// A FULL page: pageSize records, which is what makes the runner ask for more.
		rows := `[["timestamp","original","mimetype","statuscode","digest"]`
		for i := 0; i < 2; i++ {
			rows += `,["2026111901010` + string(rune('0'+i)) + `","https://example.test/full-` + string(rune('0'+i)) + `.js","application/javascript","200","FULL` + string(rune('0'+i)) + `"]`
		}
		rows += `]`
		_, _ = io.WriteString(w, rows)
	}))
	defer server.Close()

	request := Request{TaskID: fixture.taskID, Target: "example.test", PageSize: 2}
	run, err := newFixtureRunner(fixture.store, server.Client(), server.URL, "").Run(t.Context(), "wayback", request)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if run.Status != "done" {
		t.Fatalf("a run that reached the end of the index must be done, got %q (%s)", run.Status, run.LastError)
	}
	rows := sourceObservations(t, fixture.store, fixture.taskID)
	if len(rows) != 2 {
		t.Fatalf("the full first page must be committed, got %d observations", len(rows))
	}
	if requests.Load() != 2 {
		t.Fatalf("requests = %d, want 2 (the full page, then the past-the-end probe)", requests.Load())
	}
}

// Review finding p2-recon-01: one archived URL that net/url cannot parse (an
// invalid percent escape is common in crawled URLs) made publicObservation return
// an error, which failed the whole page. Nothing was committed, the cursor did not
// advance, and a resume refetched the same page and failed identically - so a host
// whose index contained one such URL could never be swept past that page. A
// per-record failure is now a counted skip.
func TestReconSkipsAMalformedRecordInsteadOfWedgeingThePage(t *testing.T) {
	fixture := newSourceFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// good, malformed (%zz is not a valid escape), good - one page.
		_, _ = io.WriteString(w, `[["timestamp","original","mimetype","statuscode","digest"],`+
			`["20261119010101","https://example.test/good-1.js","application/javascript","200","G1"],`+
			`["20261119010102","https://example.test/%zz","application/javascript","200","BAD"],`+
			`["20261119010103","https://example.test/good-2.js","application/javascript","200","G2"]]`)
	}))
	defer server.Close()

	request := Request{TaskID: fixture.taskID, Target: "example.test", PageSize: 10}
	run, err := newFixtureRunner(fixture.store, server.Client(), server.URL, "").Run(t.Context(), "wayback", request)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if run.Status != "done" {
		t.Fatalf("a page with one malformed record must still finish done, got %q (%s)", run.Status, run.LastError)
	}
	rows := sourceObservations(t, fixture.store, fixture.taskID)
	if len(rows) != 2 {
		t.Fatalf("the two good records must be committed, got %d", len(rows))
	}
	if skipped, _ := run.Counts["skipped"].(float64); skipped != 1 {
		t.Fatalf("counts.skipped = %v, want 1 (the malformed record must be counted, not hidden)", run.Counts["skipped"])
	}
}

// Review finding p2-recon-02: every capture of the same URL is a distinct evidence
// object (timestamp and digest differ), and the merge re-aggregates the whole array
// on every upsert. The review measured 5,000 objects for one URL and a 77 s run. The
// stored evidence is now bounded to the newest entries.
func TestObservationEvidenceStaysBounded(t *testing.T) {
	fixture := newSourceFixture(t)
	captures := 200
	page := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("page") != "" {
			// The provider's past-the-end shape, so each run ends after one page.
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"message":"Page 1 invalid"}`)
			return
		}
		body := `[["timestamp","original","mimetype","statuscode","digest"]`
		for i := 0; i < 100; i++ {
			// The same URL captured again and again with a new timestamp/digest.
			body += fmt.Sprintf(`,["2026111901%04d","https://example.test/popular.js","application/javascript","200","D%d-%d"]`, page*100+i, page, i)
		}
		body += `]`
		page++
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()

	request := Request{TaskID: fixture.taskID, Target: "example.test", PageSize: 100}
	for done := 0; done < captures/100; done++ {
		if _, err := newFixtureRunner(fixture.store, server.Client(), server.URL, "").Run(t.Context(), "wayback", request); err != nil {
			t.Fatalf("run %d: %v", done, err)
		}
	}
	rows := sourceObservations(t, fixture.store, fixture.taskID)
	if len(rows) != 1 {
		t.Fatalf("observations = %d, want the single canonical URL", len(rows))
	}
	if got := len(rows[0].Sources); got > 32 {
		t.Fatalf("stored evidence = %d entries, want it bounded (the review measured unbounded growth to thousands)", got)
	}
	if rows[0].SeenCount < 200 {
		t.Fatalf("seen_count = %d, want every capture still counted even though the evidence list is bounded", rows[0].SeenCount)
	}
}

// Phase 5: the URLScan.io adapter. It is a search source, not a CDX index: results are
// paginated with an opaque search_after cursor, every call needs an API key, and the
// verb is unknown - so rows are endpoint observations and never promoted assets.
func TestURLScanSourcePaginatesAndFiltersToTheExactHost(t *testing.T) {
	fixture := newSourceFixture(t)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if got := r.Header.Get("api-key"); got != "test-urlscan-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/api/v1/search/" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		if q := r.URL.Query().Get("q"); q != "domain:example.test" {
			t.Errorf("query = %q, want the exact host", q)
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("search_after") == "" {
			_, _ = io.WriteString(w, `{"results":[
				{"page":{"url":"https://example.test/app.js","domain":"example.test"},"task":{"time":"2026-11-19T01:01:02Z"},"_id":"us-one"},
				{"page":{"url":"https://off.example.test/elsewhere.js","domain":"off.example.test"},"task":{"time":"2026-11-19T01:01:03Z"},"_id":"us-off"},
				{"page":{"url":"https://example.test/main.js","domain":"example.test"},"task":{"time":"2026-11-19T01:01:04Z"},"_id":"us-two"},
				{"page":{"url":"https://example.test/attributed-away","domain":"other.example"},"task":{"time":"2026-11-19T01:01:06Z"},"_id":"us-attributed"}
			],"has_more":true,"next":"cursor-two"}`)
			return
		}
		_, _ = io.WriteString(w, `{"results":[
			{"page":{"url":"https://example.test/page?b=2&a=1","domain":"example.test"},"task":{"time":"2026-11-19T01:01:05Z"},"_id":"us-three"}
		],"has_more":false}`)
	}))
	defer server.Close()

	runner := New(Options{Store: fixture.store, Client: server.Client(),
		URLScanBaseURL: server.URL, URLScanAPIKey: "test-urlscan-key"})
	request := Request{TaskID: fixture.taskID, Target: "example.test", PageSize: 2}
	run, err := runner.Run(t.Context(), "urlscan", request)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if run.Status != "done" {
		t.Fatalf("status = %q (%s)", run.Status, run.LastError)
	}
	rows := sourceObservations(t, fixture.store, fixture.taskID)
	if len(rows) != 3 {
		t.Fatalf("observations = %d, want 3 (the off-host result must be filtered)", len(rows))
	}
	for _, row := range rows {
		if row.Method != "" {
			t.Fatalf("URLScan reports pages, not verbs: method = %q", row.Method)
		}
		if !strings.HasPrefix(row.Canonical, "https://example.test/") {
			t.Fatalf("canonical escaped the host: %q", row.Canonical)
		}
		if len(row.Sources) != 1 || row.Sources[0]["source"] != "urlscan" {
			t.Fatalf("source provenance = %+v", row.Sources)
		}
	}
	if got := len(rows[0].Sources[0]); got == 0 {
		t.Fatal("no evidence recorded")
	}
	// Two pages were fetched: the cursor is URLScan's opaque token, never constructed.
	if requests.Load() != 2 {
		t.Fatalf("requests = %d, want 2", requests.Load())
	}
}

// Without a key the adapter refuses with a message an operator can act on; it must not
// silently return an empty run, which would look like "the site has no archives".
func TestURLScanSourceRequiresAnAPIKey(t *testing.T) {
	fixture := newSourceFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the adapter must not call URLScan without a key")
	}))
	defer server.Close()
	runner := New(Options{Store: fixture.store, Client: server.Client(), URLScanBaseURL: server.URL})
	run, err := runner.Run(t.Context(), "urlscan", Request{TaskID: fixture.taskID, Target: "example.test"})
	if err == nil {
		t.Fatalf("run = %+v, want an honest failure", run)
	}
	if run.Status != "failed" {
		t.Fatalf("status = %q, want failed", run.Status)
	}
	if !strings.Contains(strings.ToLower(run.LastError), "api key") {
		t.Fatalf("error does not tell the operator what is missing: %q", run.LastError)
	}
}

// A rejected key and a rate limit are reported as themselves, not as a generic failure.
func TestURLScanSourceReportsUpstreamRefusals(t *testing.T) {
	fixture := newSourceFixture(t)
	status := http.StatusUnauthorized
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
	}))
	defer server.Close()
	runner := New(Options{Store: fixture.store, Client: server.Client(),
		URLScanBaseURL: server.URL, URLScanAPIKey: "wrong"})

	run, err := runner.Run(t.Context(), "urlscan", Request{TaskID: fixture.taskID, Target: "example.test"})
	if err == nil || !strings.Contains(strings.ToLower(run.LastError), "rejected the api key") {
		t.Fatalf("a 401 must name the key: err=%v run=%+v", err, run)
	}

	status = http.StatusTooManyRequests
	run, err = runner.Run(t.Context(), "urlscan", Request{TaskID: fixture.taskID, Target: "example.test"})
	if err == nil || !strings.Contains(strings.ToLower(run.LastError), "rate limit") {
		t.Fatalf("a 429 must name the rate limit: err=%v run=%+v", err, run)
	}
}

// Phase 5: durable source-run leases, modeled on notification delivery. Two processes
// must not run the same source+target at once, and a run left by a crashed process must
// become claimable again when its lease expires - the reason this is a lease and not a
// long transaction.
func TestReconRunLeaseExcludesASecondProcessAndSelfHeals(t *testing.T) {
	fixture := newSourceFixture(t)
	run, err := fixture.store.Start(db.ReconRun{
		TaskID: fixture.taskID, Source: "wayback", Target: "example.test",
	})
	if err != nil {
		t.Fatalf("start run: %v", err)
	}

	claimed, err := fixture.store.ClaimRun(run.ID, "process-a", time.Minute)
	if err != nil || !claimed {
		t.Fatalf("first claim = %v, err=%v", claimed, err)
	}
	// A second process is refused while the lease is live.
	if claimed, err := fixture.store.ClaimRun(run.ID, "process-b", time.Minute); err != nil || claimed {
		t.Fatalf("a live lease must refuse a second claim: claimed=%v err=%v", claimed, err)
	}
	// The holder may re-claim and renew.
	if claimed, err := fixture.store.ClaimRun(run.ID, "process-a", time.Minute); err != nil || !claimed {
		t.Fatalf("the holder must be able to re-claim: claimed=%v err=%v", claimed, err)
	}
	if err := fixture.store.RenewRunLease(run.ID, "process-a", time.Minute); err != nil {
		t.Fatalf("renew: %v", err)
	}
	// A non-holder cannot renew, which is how a process notices it lost the run.
	if err := fixture.store.RenewRunLease(run.ID, "process-b", time.Minute); err == nil {
		t.Fatal("a non-holder must not be able to renew the lease")
	}

	// Crash simulation: the lease expires without being released, and the next process
	// takes the run over.
	if _, err := fixture.db.Exec(`UPDATE recon_source_runs SET lease_until=now()-interval '1 second' WHERE id=$1`, run.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = fixture.store.ClaimRun(run.ID, "process-c", time.Minute)
	if err != nil || !claimed {
		t.Fatalf("an expired lease must be claimable (self-healing): claimed=%v err=%v", claimed, err)
	}

	// Releasing frees the run immediately.
	if err := fixture.store.ReleaseRunLease(run.ID, "process-c"); err != nil {
		t.Fatalf("release: %v", err)
	}
	if claimed, err := fixture.store.ClaimRun(run.ID, "process-d", time.Minute); err != nil || !claimed {
		t.Fatalf("a released run must be claimable: claimed=%v err=%v", claimed, err)
	}
	// A finished run is never claimable, even with an empty owner.
	if _, err := fixture.db.Exec(`UPDATE recon_source_runs SET finished_at=now(), status='done', lease_owner='', lease_until=NULL WHERE id=$1`, run.ID); err != nil {
		t.Fatal(err)
	}
	if claimed, err := fixture.store.ClaimRun(run.ID, "process-e", time.Minute); err != nil || claimed {
		t.Fatalf("a finished run must not be claimable: claimed=%v err=%v", claimed, err)
	}
}

// The runner claims for real: a second runner pointed at the same run is refused with an
// honest message instead of writing over the first one's page commits.
func TestReconRunnerRefusesAConcurrentlyClaimedRun(t *testing.T) {
	fixture := newSourceFixture(t)
	run, err := fixture.store.Start(db.ReconRun{TaskID: fixture.taskID, Source: "wayback", Target: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := fixture.store.ClaimRun(run.ID, "another-process", time.Minute); err != nil || !claimed {
		t.Fatalf("seed claim: %v %v", claimed, err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `[["timestamp","original"]]`)
	}))
	defer server.Close()
	runner := newFixtureRunner(fixture.store, server.Client(), server.URL, "")
	runner.owner = "this-process"
	_, err = runner.Run(t.Context(), "wayback", Request{TaskID: fixture.taskID, Target: "example.test", Resume: true})
	if err == nil || !strings.Contains(err.Error(), "claimed by another process") {
		t.Fatalf("err = %v, want a lease refusal", err)
	}
}

// Spec Phase 5 asks for "persistent source run leases AND checkpoints, modeled on
// notification delivery". The lease tests never exercised the checkpoint side, so this
// pins the pair: a crashed process leaves a RUNNING row with a committed cursor and a live
// lease; a second process is refused while that lease lives, and takes the SAME run over
// once it expires, continuing from the committed page instead of refetching page one.
func TestCrashedRunResumesFromItsCheckpointOnceTheLeaseExpires(t *testing.T) {
	fixture := newSourceFixture(t)
	run, err := fixture.store.Start(db.ReconRun{TaskID: fixture.taskID, Source: "wayback", Target: "example.test"})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	// Page one was committed before the "crash": one observation, cursor at page 1.
	firstPage := []db.Observation{{
		TaskID: fixture.taskID, Kind: "endpoint", Canonical: "https://example.test/page-one.js",
		Attributes: map[string]any{"url": "https://example.test/page-one.js"},
		Sources:    []map[string]any{{"source": "wayback", "digest": "P1"}},
	}}
	if err := fixture.store.CommitBatch(run.ID, firstPage, map[string]any{"page": "1"}, map[string]any{"pages": 1, "records": 1, "accepted": 1}); err != nil {
		t.Fatalf("commit first page: %v", err)
	}
	// The crashed process still holds a live lease.
	if claimed, err := fixture.store.ClaimRun(run.ID, "crashed-process", time.Minute); err != nil || !claimed {
		t.Fatalf("crash claim: %v %v", claimed, err)
	}

	var requestedPages []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedPages = append(requestedPages, r.URL.Query().Get("page"))
		w.Header().Set("Content-Type", "application/json")
		// The resumed run must ask for page 1, not page 0.
		_, _ = io.WriteString(w, `[["timestamp","original"],["20261119010200","https://example.test/page-two.js"]]`)
	}))
	defer server.Close()
	runner := newFixtureRunner(fixture.store, server.Client(), server.URL, "")
	runner.owner = "resuming-process"

	// While the crashed process's lease is live, the run is not taken over.
	if _, err := runner.Run(t.Context(), "wayback", Request{TaskID: fixture.taskID, Target: "example.test", PageSize: 10, Resume: true}); err == nil ||
		!strings.Contains(err.Error(), "claimed by another process") {
		t.Fatalf("a live crashed lease must block the takeover: %v", err)
	}

	// Once the lease expires (the crash-detection path), the same run is resumed.
	if _, err := fixture.db.Exec(`UPDATE recon_source_runs SET lease_until=now()-interval '1 second' WHERE id=$1`, run.ID); err != nil {
		t.Fatal(err)
	}
	resumed, err := runner.Run(t.Context(), "wayback", Request{TaskID: fixture.taskID, Target: "example.test", PageSize: 10, Resume: true})
	if err != nil {
		t.Fatalf("resume after lease expiry: %v", err)
	}
	if resumed.ID != run.ID {
		t.Fatalf("resume created run %d instead of continuing %d", resumed.ID, run.ID)
	}
	if resumed.Status != "done" {
		t.Fatalf("status = %q (%s)", resumed.Status, resumed.LastError)
	}
	if len(requestedPages) != 1 || requestedPages[0] != "1" {
		t.Fatalf("resume fetched pages %v, want exactly the committed cursor page 1", requestedPages)
	}
	rows := sourceObservations(t, fixture.store, fixture.taskID)
	if len(rows) != 2 {
		t.Fatalf("observations = %d, want the committed page kept and the resumed page added", len(rows))
	}
	// The completed run holds no lease: nothing is left claimed.
	var owner string
	if err := fixture.db.QueryRow(`SELECT lease_owner FROM recon_source_runs WHERE id=$1`, run.ID).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if owner != "" {
		t.Fatalf("a finished run still holds a lease (%q)", owner)
	}
}
