package server

import (
	"strings"
	"testing"
	"time"
)

// hackenProofFixturePayload mirrors the real /programs/<slug> Nuxt payload shape:
// a flat array where objects reference other entries by index.
const hackenProofFixturePayload = `[
  ["ShallowReactive",1],
  {"data":2,"state":6},
  ["ShallowReactive",3],
  {"program":4},
  {"title":5,"state":6,"status":7,"companyName":8,"endDate":9,"startDate":10,"activityStatus":11,"programRules":27,"rewards":14,"scopes":18},
  "LACHAIN.IO",
  "published",
  "LIVE",
  "Latoken",
  "21 Apr 2023",
  "16 Feb 2022",
  {"name":12,"downtime":13},
  "Completed",
  112931506.7,
  {"critical_max":15,"critical_min":16,"high_max":17,"high_min":17,"medium_max":17,"medium_min":17,"low_max":17,"low_min":17},
  1500,
  1500,
  900,
  [19,23],
  {"criticality":20,"id":21,"out_of_scope":22,"target":21,"target_description":21,"title":21},
  "Critical",
  "app.lachain.io",
  false,
  {"criticality":20,"id":24,"out_of_scope":25,"target":24,"target_description":26,"title":24},
  "ladex.exchange",
  true,
  "Temporary out of scope",
  "Report reproducible issues only."
]`

func TestParseHackenProofPageReadsActivityStatus(t *testing.T) {
	html := []byte(`<!doctype html><html><body><script type="application/json" id="__NUXT_DATA__">` +
		hackenProofFixturePayload + `</script></body></html>`)

	page, err := parseHackenProofPage(html)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if page.Title != "LACHAIN.IO" {
		t.Errorf("title = %q", page.Title)
	}
	if page.Activity != "Completed" {
		t.Errorf("activity = %q, want Completed", page.Activity)
	}
	if page.EndDate != "21 Apr 2023" {
		t.Errorf("endDate = %q", page.EndDate)
	}
	if page.CompanyName != "Latoken" {
		t.Errorf("companyName = %q", page.CompanyName)
	}
	if page.Rewards == nil || page.Rewards.CriticalMax != 1500 {
		t.Errorf("rewards not parsed: %+v", page.Rewards)
	}
	// Out-of-scope entries are excluded, so only the in-scope target remains.
	if len(page.Scopes) != 1 || page.Scopes[0].Target != "app.lachain.io" {
		t.Fatalf("scopes = %+v, want one in-scope target", page.Scopes)
	}
}

func TestParseHackenProofPageRejectsPageWithoutPayload(t *testing.T) {
	if _, err := parseHackenProofPage([]byte("<html><body>maintenance</body></html>")); err == nil {
		t.Fatal("expected an error for a page with no program payload")
	}
}

func TestHackenProofSubmissionState(t *testing.T) {
	past := time.Now().AddDate(-1, 0, 0)
	future := time.Now().AddDate(1, 0, 0)
	cases := []struct {
		status   string
		activity string
		endDate  *time.Time
		want     string
	}{
		// A paused program is paused whatever its activity says.
		{"PAUSED", "", nil, "paused"},
		{"PAUSED", "Active", nil, "paused"},
		// A completed program is closed even though its status stays LIVE.
		{"LIVE", "Completed", nil, "closed"},
		{"LIVE", "Active", nil, "open"},
		// No activity name: the status and the end date decide.
		{"LIVE", "", &past, "closed"},
		{"LIVE", "", &future, "open"},
		{"LIVE", "", nil, "open"},
		{"", "", nil, ""},
		{"FINISHED", "", nil, "closed"},
	}
	for _, tc := range cases {
		if got := hackenProofSubmissionState(tc.status, tc.activity, tc.endDate); got != tc.want {
			t.Errorf("hackenProofSubmissionState(%q,%q,%v) = %q, want %q",
				tc.status, tc.activity, tc.endDate, got, tc.want)
		}
	}
}

func TestHackenProofEnrichSetsSubmissionState(t *testing.T) {
	source := &hackenProofSource{info: map[string]hackenProofProgramInfo{}}
	source.pages = map[string]hackenProofPageProgram{
		"lachain-dot-io": {
			Title:    "LACHAIN.IO",
			Status:   "LIVE",
			Activity: "Completed",
			Rewards:  &hackenProofRewards{CriticalMax: 1500, CriticalMin: 1500},
		},
	}
	snap := hackenProofSnapshot("lachain-dot-io")
	if err := source.EnrichSnapshot(&snap); err != nil {
		t.Fatal(err)
	}
	if snap.SubmissionState != "closed" {
		t.Errorf("submission_state = %q, want closed", snap.SubmissionState)
	}
	if strings.ToLower(snap.State) != "live" {
		t.Errorf("state = %q, want live", snap.State)
	}
	if snap.Name != "LACHAIN.IO" {
		t.Errorf("name = %q", snap.Name)
	}
}

// The page's start date is the program's launch: it dates assets present on the first
// read, and lets a program launched this week count as new.
func TestHackenProofEnrichSetsLaunchDate(t *testing.T) {
	source := &hackenProofSource{info: map[string]hackenProofProgramInfo{}, pages: map[string]hackenProofPageProgram{
		"acme":   {Title: "Acme", Status: "LIVE", Activity: "Active", StartDate: "16 Feb 2022"},
		"nodate": {Title: "No date", Status: "LIVE", Activity: "Active"},
	}}
	snap := hackenProofSnapshot("acme")
	if err := source.EnrichSnapshot(&snap); err != nil {
		t.Fatal(err)
	}
	want := time.Date(2022, 2, 16, 0, 0, 0, 0, time.UTC)
	if snap.StartedAcceptingAt == nil || !snap.StartedAcceptingAt.Equal(want) {
		t.Fatalf("launch = %v, want %v", snap.StartedAcceptingAt, want)
	}

	// A page without a date must not erase a launch date learned earlier.
	prior := time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)
	other := hackenProofSnapshot("nodate")
	other.StartedAcceptingAt = &prior
	if err := source.EnrichSnapshot(&other); err != nil {
		t.Fatal(err)
	}
	if other.StartedAcceptingAt == nil || !other.StartedAcceptingAt.Equal(prior) {
		t.Fatalf("a page without a date erased the known launch: %v", other.StartedAcceptingAt)
	}
}
