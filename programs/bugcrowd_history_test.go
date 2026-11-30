package programs

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestDateScopeFromHistoryDatesAnAssetByTheVersionThatIntroducedIt: Bugcrowd publishes
// no per-asset date, so freshness has to come from the brief's version history. An asset
// that exists now but not in the previous version was added by the current version. The
// walk reads newest-first with a <=5 day window of versions, dates the introduced asset,
// dates an asset present in an older version by that version's publication, and keeps
// undated the one that already existed in the oldest version read.
func TestDateScopeFromHistoryDatesAnAssetByTheVersionThatIntroducedIt(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	// Three versions: v3 (current, 1d ago) introduced new.example; v2 (3d ago)
	// introduced mid.example; v1 (9d ago) already had old.example.
	docs := map[string]string{
		"/engagements/acme/changelog/v3": `{"isLoggedIn":true,"data":{"scope":[{"id":"g","name":"g","inScope":true,"targets":[` +
			`{"name":"old.example","uri":"old.example","category":"website"},` +
			`{"name":"mid.example","uri":"mid.example","category":"website"},` +
			`{"name":"new.example","uri":"new.example","category":"website"}]}]}}`,
		"/engagements/acme/changelog/v2": `{"isLoggedIn":true,"data":{"scope":[{"id":"g","name":"g","inScope":true,"targets":[` +
			`{"name":"old.example","uri":"old.example","category":"website"},` +
			`{"name":"mid.example","uri":"mid.example","category":"website"}]}]}}`,
		"/engagements/acme/changelog/v1": `{"isLoggedIn":true,"data":{"scope":[{"id":"g","name":"g","inScope":true,"targets":[` +
			`{"name":"old.example","uri":"old.example","category":"website"}]}]}}`,
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/engagements/acme/changelog.json":
			fmt.Fprintf(w, `{"changelogs":[
			 {"changelogState":"Latest","changelogShowUrl":"/engagements/acme/changelog/v3","publishedAt":%q},
			 {"changelogShowUrl":"/engagements/acme/changelog/v2","publishedAt":%q},
			 {"changelogShowUrl":"/engagements/acme/changelog/v1","publishedAt":%q}]}`,
				now.AddDate(0, 0, -1).Format(time.RFC3339),
				now.AddDate(0, 0, -3).Format(time.RFC3339),
				now.AddDate(0, 0, -9).Format(time.RFC3339))
			return
		}
		// fetchDocument appends ".json" to the changelog path.
		path := strings.TrimSuffix(r.URL.Path, ".json")
		if body, ok := docs[path]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	c := NewBugcrowdClient("session-cookie")
	c.BaseURL = srv.URL
	items := []ScopeItem{
		{AssetType: "website", Identifier: "old.example"},
		{AssetType: "website", Identifier: "mid.example"},
		{AssetType: "website", Identifier: "new.example"},
	}
	got, err := c.DateScopeFromHistory(context.Background(), "acme", items, 30*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]time.Time{}
	for _, it := range got {
		byID[it.Identifier] = it.CreatedAt
	}
	if d := byID["new.example"]; !d.Equal(now.AddDate(0, 0, -1)) {
		t.Fatalf("new.example dated %v, want the current version's date", d)
	}
	if d := byID["mid.example"]; !d.Equal(now.AddDate(0, 0, -3)) {
		t.Fatalf("mid.example dated %v, want the version that introduced it", d)
	}
	if d := byID["old.example"]; !d.IsZero() {
		t.Fatalf("old.example dated %v, want undated (present in the oldest version read)", d)
	}
}

// TestDateScopeFromHistoryBoundsAnUnchangedProgram: a program whose newest brief version is
// older than the window cannot have gained scope inside it, so every asset is dated with
// that version's date as an upper bound - "definitely not new" instead of "unknown". Without
// this, the board reports "we cannot tell" for programs that are simply quiet.
func TestDateScopeFromHistoryBoundsAnUnchangedProgram(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	oldVersion := now.AddDate(0, 0, -60)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/engagements/quiet/changelog.json" {
			fmt.Fprintf(w, `{"changelogs":[{"changelogState":"Latest","changelogShowUrl":"/engagements/quiet/changelog/v9","publishedAt":%q}]}`, oldVersion.Format(time.RFC3339))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	c := NewBugcrowdClient("session-cookie")
	c.BaseURL = srv.URL
	items := []ScopeItem{
		{AssetType: "website", Identifier: "old1.example"},
		{AssetType: "website", Identifier: "old2.example"},
	}
	got, err := c.DateScopeFromHistory(context.Background(), "quiet", items, 30*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range got {
		if !it.CreatedAt.Equal(oldVersion) || !it.DateBound {
			t.Fatalf("%s: date=%v bound=%v, want the newest version's date as a bound", it.Identifier, it.CreatedAt, it.DateBound)
		}
		if it.DateFromHistory {
			t.Fatalf("%s: a bound is not an introduction date", it.Identifier)
		}
	}
}
