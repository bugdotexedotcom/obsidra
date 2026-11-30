package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// TestOOBCallbackRecordsAgainstItsToken: a third-party system calls the public path with
// no session; the hit must be filed under the task that minted the token, with the
// request details that make it evidence.
func TestOOBCallbackRecordsAgainstItsToken(t *testing.T) {
	e := newInsightEnv(t)
	// The OOB routes are registered by registerOOB; wire them onto this env's mux.
	e.s.registerOOB(e.mux)
	callback := e.s.oobCallbackHandler()
	task, err := e.pg.CreateTask("oob", "prove blind ssrf", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := e.pg.NewOOBToken(t.Context(), task.ID, "blind ssrf", 0)
	if err != nil {
		t.Fatal(err)
	}

	// Unauthenticated request, exactly what a target's SSRF fetch looks like.
	req := httptest.NewRequest(http.MethodGet, "/oob/"+tok.Token+"?probe=1", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (target-side fetcher)")
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	rec := httptest.NewRecorder()
	callback.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("callback status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}

	hits, err := e.pg.ListOOBHits(t.Context(), task.ID, tok.Token, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 {
		t.Fatalf("hits = %d, want 1", len(hits))
	}
	h := hits[0]
	if h.TaskID != task.ID || h.Method != http.MethodGet || !strings.Contains(h.Path, tok.Token) {
		t.Fatalf("hit = %+v, want the callback filed under task %d", h, task.ID)
	}
	if !strings.Contains(h.UserAgent, "target-side fetcher") {
		t.Fatalf("user agent not captured: %q", h.UserAgent)
	}
	if h.Headers["X-Forwarded-For"] != "198.51.100.7" {
		t.Fatalf("headers not captured: %+v", h.Headers)
	}

	// The authenticated read side returns it, newest first, and honours after_id.
	readRec := httptest.NewRecorder()
	readReq := httptest.NewRequest(http.MethodGet, "/api/tasks/"+strconv.FormatInt(task.ID, 10)+"/oob/hits", nil)
	e.mux.ServeHTTP(readRec, readReq)
	var payload struct {
		Hits  []map[string]any `json:"hits"`
		Count int              `json:"count"`
	}
	if err := json.Unmarshal(readRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("%v: %s", err, readRec.Body.String())
	}
	if payload.Count != 1 {
		t.Fatalf("api count = %d, want 1 (%s)", payload.Count, readRec.Body.String())
	}
}

// TestOOBCallbackWithATrailingPathStillRecords: payload URLs routinely carry a path after
// the token (an SSRF probe hits /<token>/latest/meta-data/). A single-segment route let those
// fall through to the SPA handler, which answered 200 without recording - a false negative
// that looks like a successful callback.
func TestOOBCallbackWithATrailingPathStillRecords(t *testing.T) {
	e := newInsightEnv(t)
	e.s.registerOOB(e.mux)
	callback := e.s.oobCallbackHandler()
	task, err := e.pg.CreateTask("oob path", "prove blind ssrf", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := e.pg.NewOOBToken(t.Context(), task.ID, "ssrf", 0)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/oob/"+tok.Token+"/latest/meta-data/iam/", nil)
	rec := httptest.NewRecorder()
	callback.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	hits, err := e.pg.ListOOBHits(t.Context(), task.ID, tok.Token, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 {
		t.Fatalf("hits = %d, want 1 for a token URL with a trailing path", len(hits))
	}
	if !strings.Contains(hits[0].Path, "/latest/meta-data/iam/") {
		t.Fatalf("path not captured: %q", hits[0].Path)
	}
}

// TestOOBUnknownTokenIsNotAnOracle: an unknown token must look like a missing page, so the
// public endpoint cannot be used to discover which tokens are live.
func TestOOBUnknownTokenIsNotAnOracle(t *testing.T) {
	e := newInsightEnv(t)
	e.s.registerOOB(e.mux)
	callback := e.s.oobCallbackHandler()
	req := httptest.NewRequest(http.MethodGet, "/oob/deadbeefdeadbeefdeadbeefdeadbeef", nil)
	rec := httptest.NewRecorder()
	callback.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown token status = %d, want 404", rec.Code)
	}
}
