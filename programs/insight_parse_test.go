package programs

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

const (
	testEm = "\u2014"
	testEn = "\u2013"
)

func parseTestInput() InsightInput {
	return InsightInput{
		ProgramID:       7,
		WindowDays:      14,
		SubmissionState: "open",
		OffersBounties:  true,
		FreshAssets: []InsightFreshAsset{
			{Type: "URL", Identifier: "api.acme.test", Bounty: true},
			{Type: "WILDCARD", Identifier: "*.acme.test", Bounty: true},
			{Type: "SMART_CONTRACT", Identifier: "0xAbC123"},
			{Type: "IOS_APP", Identifier: "com.acme.mobile"},
			{Type: "URL", Identifier: "admin.acme.test"},
			{Type: "URL", Identifier: "beta.acme.test"},
			{Type: "URL", Identifier: "cdn.acme.test"},
		},
	}
}

const validReply = `{"priority":85,"verdict":"hunt_now","summary":"Three new assets with a critical wildcard.","reasons":["3 fresh assets, 2 bounty eligible"],"angles":["Enumerate subdomains of *.acme.test"],"risks":["No automated scanning"],"assets":[{"identifier":"*.acme.test","interest":"high","note":"Wildcard with critical severity"}]}`

func mustParse(t *testing.T, reply string, in InsightInput) Insight {
	t.Helper()
	got, err := ParseInsight(reply, in)
	if err != nil {
		t.Fatalf("ParseInsight(%q): %v", reply, err)
	}
	return got
}

func TestParseInsightPlainObject(t *testing.T) {
	got := mustParse(t, validReply, parseTestInput())
	if got.ProgramID != 7 || got.WindowDays != 14 {
		t.Fatalf("program and window must come from the input: %+v", got)
	}
	if got.Priority != 85 || got.Verdict != VerdictHuntNow {
		t.Fatalf("priority/verdict = %d/%s", got.Priority, got.Verdict)
	}
	if got.Summary != "Three new assets with a critical wildcard." {
		t.Fatalf("summary = %q", got.Summary)
	}
	if len(got.Reasons) != 1 || len(got.Angles) != 1 || len(got.Risks) != 1 {
		t.Fatalf("lists = %v %v %v", got.Reasons, got.Angles, got.Risks)
	}
	if len(got.Assets) != 1 || got.Assets[0] != (InsightAsset{Identifier: "*.acme.test", Interest: InterestHigh, Note: "Wildcard with critical severity"}) {
		t.Fatalf("assets = %+v", got.Assets)
	}
	if got.Model != "" || !got.GeneratedAt.IsZero() || got.Stale {
		t.Fatal("model, generation time and staleness belong to the caller")
	}
}

func TestParseInsightToleratesFencesAndProse(t *testing.T) {
	for name, reply := range map[string]string{
		"json fence":        "```json\n" + validReply + "\n```",
		"bare fence":        "```\n" + validReply + "\n```",
		"prose before":      "Here is my verdict for this program:\n" + validReply,
		"prose after":       validReply + "\nLet me know if you want more detail.",
		"prose both sides":  "Sure! {not json}\n```json\n" + validReply + "\n```\nHope this helps {really}.",
		"leading blank":     "\n\n  " + validReply + "  \n",
		"unrelated object":  `{"example": true} then ` + validReply,
		"wrapped in object": `{"result":` + validReply + `}`,
		"inside an array":   "[" + validReply + "]",
	} {
		got, err := ParseInsight(reply, parseTestInput())
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got.Priority != 85 || got.Summary == "" {
			t.Errorf("%s: parsed %+v", name, got)
		}
	}
}

func TestParseInsightBracesInsideStringsDoNotConfuseTheScanner(t *testing.T) {
	reply := `Result: {"priority":60,"summary":"Uses {braces} and a \"quoted } brace\" in text.","reasons":["a } b { c"]}`
	got := mustParse(t, reply, parseTestInput())
	if !strings.Contains(got.Summary, "{braces}") || got.Reasons[0] != "a } b { c" {
		t.Fatalf("string contents were damaged: %+v", got)
	}
}

func TestParseInsightRejectsUnusableReplies(t *testing.T) {
	for name, tc := range map[string]struct{ reply, wantErr string }{
		"empty":                 {"", "empty"},
		"whitespace":            {" \n\t ", "empty"},
		"plain refusal":         {"I cannot help with that request.", "no JSON object"},
		"truncated object":      {`{"priority": 80, "summary": "cut off`, "no JSON object"},
		"array of numbers":      {`[1, 2, 3]`, "no JSON object"},
		"array without summary": {`[{"priority": 80}]`, "summary is missing"},
		"unrelated object":      {`{"hello": "world"}`, "none of the expected fields"},
		"empty summary":         {`{"priority": 80, "summary": ""}`, "summary is missing"},
		"blank summary":         {`{"priority": 80, "summary": "   \n "}`, "summary is missing"},
		"missing summary":       {`{"priority": 80, "verdict": "hunt_now"}`, "summary is missing"},
		"summary wrong type":    {`{"priority": 80, "summary": ["a"]}`, "summary is missing"},
		"summary only dashes":   {`{"priority": 80, "summary": "` + testEm + `"}`, "summary is missing"},
		"no priority, no verb":  {`{"summary": "fine"}`, "priority is missing"},
		"bad priority, bad verb": {
			`{"priority": "high", "verdict": "amazing", "summary": "fine"}`, "priority is missing",
		},
	} {
		_, err := ParseInsight(tc.reply, parseTestInput())
		if err == nil {
			t.Errorf("%s: expected an error", name)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: error %q does not mention %q", name, err, tc.wantErr)
		}
	}
}

func TestParseInsightClampsPriority(t *testing.T) {
	for name, tc := range map[string]struct {
		priority string
		want     int
		verdict  string
	}{
		"above range":     {"150", 100, VerdictHuntNow},
		"far above":       {"99999999", 100, VerdictHuntNow},
		"below range":     {"-20", 0, VerdictSkip},
		"fraction rounds": {"79.6", 80, VerdictHuntNow},
		"fraction down":   {"49.4", 49, VerdictLow},
		"numeric string":  {`"72"`, 72, VerdictWorthALook},
		"percent string":  {`"72%"`, 72, VerdictWorthALook},
		"exact top":       {"100", 100, VerdictHuntNow},
		"exact zero":      {"0", 0, VerdictSkip},
	} {
		got := mustParse(t, `{"priority":`+tc.priority+`,"summary":"ok"}`, parseTestInput())
		if got.Priority != tc.want || got.Verdict != tc.verdict {
			t.Errorf("%s: priority %s gave %d/%s, want %d/%s", name, tc.priority, got.Priority, got.Verdict, tc.want, tc.verdict)
		}
	}
}

func TestParseInsightDerivesVerdictFromPriority(t *testing.T) {
	for name, tc := range map[string]struct {
		priority int
		verdict  string
		want     string
	}{
		"agrees":                 {90, "hunt_now", VerdictHuntNow},
		"stated too high":        {30, "hunt_now", VerdictLow},
		"stated too low":         {85, "skip", VerdictHuntNow},
		"worth a look conflict":  {10, "worth_a_look", VerdictSkip},
		"unknown verdict":        {55, "amazing", VerdictWorthALook},
		"empty verdict":          {5, "", VerdictSkip},
		"loose wording":          {85, "Hunt Now", VerdictHuntNow},
		"edge of hunt now":       {80, "worth_a_look", VerdictHuntNow},
		"edge below hunt now":    {79, "hunt_now", VerdictWorthALook},
		"edge of worth a look":   {50, "low", VerdictWorthALook},
		"edge below worth":       {49, "worth_a_look", VerdictLow},
		"edge of low":            {20, "skip", VerdictLow},
		"edge below low":         {19, "low", VerdictSkip},
		"verdict case and dash":  {95, "HUNT-NOW", VerdictHuntNow},
		"verdict not a string":   {60, "", VerdictWorthALook},
		"conflicting big spread": {0, "hunt_now", VerdictSkip},
	} {
		reply := fmt.Sprintf(`{"priority":%d,"verdict":%q,"summary":"ok"}`, tc.priority, tc.verdict)
		got := mustParse(t, reply, parseTestInput())
		if got.Verdict != tc.want || got.Priority != tc.priority {
			t.Errorf("%s: got %d/%s, want %d/%s", name, got.Priority, got.Verdict, tc.priority, tc.want)
		}
	}
}

func TestParseInsightUsesVerdictWhenPriorityIsMissing(t *testing.T) {
	for verdict, want := range map[string]int{VerdictHuntNow: 90, VerdictWorthALook: 65, VerdictLow: 35, VerdictSkip: 10} {
		got := mustParse(t, fmt.Sprintf(`{"verdict":%q,"summary":"ok"}`, verdict), parseTestInput())
		if got.Priority != want || got.Verdict != verdict {
			t.Errorf("verdict %s without a priority gave %d/%s, want %d/%s", verdict, got.Priority, got.Verdict, want, verdict)
		}
		if VerdictForPriority(want) != verdict {
			t.Errorf("the stand-in priority %d is not inside the %s band", want, verdict)
		}
	}
}

func TestParseInsightHoldsPriorityToTheProgramState(t *testing.T) {
	tests := map[string]struct {
		mutate  func(*InsightInput)
		want    int
		verdict string
	}{
		"open and paying":    {func(*InsightInput) {}, 95, VerdictHuntNow},
		"paused submissions": {func(in *InsightInput) { in.SubmissionState = "paused" }, 49, VerdictLow},
		"closed submissions": {func(in *InsightInput) { in.SubmissionState = "closed" }, 49, VerdictLow},
		"unknown state":      {func(in *InsightInput) { in.SubmissionState = "" }, 95, VerdictHuntNow},
		"no bounties":        {func(in *InsightInput) { in.OffersBounties = false }, 79, VerdictWorthALook},
		"paused and no pay":  {func(in *InsightInput) { in.SubmissionState = "paused"; in.OffersBounties = false }, 49, VerdictLow},
	}
	for name, tc := range tests {
		in := parseTestInput()
		tc.mutate(&in)
		got := mustParse(t, `{"priority":95,"verdict":"hunt_now","summary":"ok"}`, in)
		if got.Priority != tc.want || got.Verdict != tc.verdict {
			t.Errorf("%s: got %d/%s, want %d/%s", name, got.Priority, got.Verdict, tc.want, tc.verdict)
		}
	}
	low := mustParse(t, `{"priority":30,"summary":"ok"}`, func() InsightInput { in := parseTestInput(); in.SubmissionState = "paused"; return in }())
	if low.Priority != 30 {
		t.Fatalf("a priority under the ceiling must be left alone, got %d", low.Priority)
	}
}

func TestParseInsightDropsAssetsTheModelWasNotGiven(t *testing.T) {
	reply := `{"priority":80,"summary":"ok","assets":[
		{"identifier":"evil.example.com","interest":"high","note":"invented"},
		{"identifier":"api.acme.test","interest":"medium","note":"real one"},
		{"identifier":"api.acme.test","interest":"high","note":"repeated"},
		{"identifier":"API.ACME.TEST","interest":"low","note":"same asset in another case"},
		{"identifier":"` + "`" + `0xabc123` + "`" + `","interest":"high","note":"wrapped in backticks, other case"},
		{"identifier":"admin.acme.test","interest":"critical","note":"interest level that does not exist"},
		{"identifier":"beta.acme.test","note":"no interest at all"},
		{"identifier":"","interest":"high","note":"no identifier"},
		"cdn.acme.test",
		{"identifier":"com.acme.mobile","interest":" HIGH ","note":"  padded   interest  "}
	]}`
	got := mustParse(t, reply, parseTestInput())
	want := []InsightAsset{
		{Identifier: "0xAbC123", Interest: InterestHigh, Note: "wrapped in backticks, other case"},
		{Identifier: "com.acme.mobile", Interest: InterestHigh, Note: "padded interest"},
		{Identifier: "api.acme.test", Interest: InterestMedium, Note: "real one"},
	}
	if len(got.Assets) != len(want) {
		t.Fatalf("assets = %+v, want %+v", got.Assets, want)
	}
	for i := range want {
		if got.Assets[i] != want[i] {
			t.Errorf("assets[%d] = %+v, want %+v", i, got.Assets[i], want[i])
		}
	}
	for _, a := range got.Assets {
		found := false
		for _, f := range parseTestInput().FreshAssets {
			if f.Identifier == a.Identifier {
				found = true
			}
		}
		if !found {
			t.Errorf("asset %q is not one of the facts: the stored identifier must be the input's own", a.Identifier)
		}
	}
}

func TestParseInsightAssetsAreCappedAndSortedByInterest(t *testing.T) {
	in := parseTestInput()
	var entries []string
	for i, a := range in.FreshAssets {
		interest := []string{"low", "medium", "high"}[i%3]
		entries = append(entries, fmt.Sprintf(`{"identifier":%q,"interest":%q,"note":"n%d"}`, a.Identifier, interest, i))
	}
	got := mustParse(t, `{"priority":70,"summary":"ok","assets":[`+strings.Join(entries, ",")+`]}`, in)
	if len(got.Assets) != insightMaxItems {
		t.Fatalf("assets = %d, want at most %d", len(got.Assets), insightMaxItems)
	}
	rank := map[string]int{"high": 0, "medium": 1, "low": 2}
	for i := 1; i < len(got.Assets); i++ {
		if rank[got.Assets[i-1].Interest] > rank[got.Assets[i].Interest] {
			t.Fatalf("assets are not ordered high to low interest: %+v", got.Assets)
		}
	}
}

func TestParseInsightWithoutFreshAssetsKeepsNoAssetNotes(t *testing.T) {
	in := parseTestInput()
	in.FreshAssets = nil
	got := mustParse(t, validReply, in)
	if got.Assets == nil || len(got.Assets) != 0 {
		t.Fatalf("assets = %#v, want an empty non-nil list", got.Assets)
	}
}

func TestParseInsightTrimsAndCapsLists(t *testing.T) {
	long := strings.Repeat("word ", 80)
	reply := fmt.Sprintf(`{"priority":60,"summary":"ok","reasons":["  one  ","two","","  ","three","four","five","six","seven"],
		"angles":[%q],"risks":["Dup","dup","DUP","kept", 42, null, {"a":1}]}`, long)
	got := mustParse(t, reply, parseTestInput())

	if want := []string{"one", "two", "three", "four", "five"}; strings.Join(got.Reasons, "|") != strings.Join(want, "|") {
		t.Fatalf("reasons = %v, want the first five non-empty items", got.Reasons)
	}
	if len(got.Angles) != 1 || len([]rune(got.Angles[0])) > insightMaxItemChars || !strings.HasSuffix(got.Angles[0], "...") {
		t.Fatalf("a long item must be cut to %d characters ending in ..., got %d: %q", insightMaxItemChars, len([]rune(got.Angles[0])), got.Angles[0])
	}
	if strings.Join(got.Risks, "|") != "Dup|kept" {
		t.Fatalf("risks = %v, want repeats and non-text items dropped", got.Risks)
	}
}

func TestParseInsightAcceptsAListGivenAsOneString(t *testing.T) {
	got := mustParse(t, `{"priority":60,"summary":"ok","reasons":"only one reason","angles":null,"risks":42}`, parseTestInput())
	if len(got.Reasons) != 1 || got.Reasons[0] != "only one reason" {
		t.Fatalf("reasons = %v", got.Reasons)
	}
	if got.Angles == nil || got.Risks == nil || len(got.Angles) != 0 || len(got.Risks) != 0 {
		t.Fatalf("absent or wrong-typed lists must become empty non-nil lists: %#v %#v", got.Angles, got.Risks)
	}
}

func TestParseInsightCapsTheSummary(t *testing.T) {
	long := strings.Repeat("sentence ", 80)
	got := mustParse(t, fmt.Sprintf(`{"priority":60,"summary":%q}`, long), parseTestInput())
	if n := len([]rune(got.Summary)); n > insightMaxSummary {
		t.Fatalf("summary = %d characters, want at most %d", n, insightMaxSummary)
	}
	if !strings.HasSuffix(got.Summary, "...") {
		t.Fatalf("a cut summary must say so: %q", got.Summary)
	}

	exact := strings.Repeat("a", insightMaxSummary)
	got = mustParse(t, fmt.Sprintf(`{"priority":60,"summary":%q}`, exact), parseTestInput())
	if got.Summary != exact {
		t.Fatal("a summary of exactly the limit must be kept whole")
	}
}

func TestParseInsightCountsCharactersNotBytes(t *testing.T) {
	multi := strings.Repeat("\u00e9", 300)
	got := mustParse(t, fmt.Sprintf(`{"priority":60,"summary":%q,"reasons":[%q]}`, multi, multi), parseTestInput())
	if n := len([]rune(got.Summary)); n != insightMaxSummary || !strings.HasSuffix(got.Summary, "...") {
		t.Fatalf("summary = %d characters", n)
	}
	if n := len([]rune(got.Reasons[0])); n != insightMaxItemChars {
		t.Fatalf("reason = %d characters, want %d", n, insightMaxItemChars)
	}
}

func TestParseInsightRemovesForbiddenDashesFromModelText(t *testing.T) {
	reply := fmt.Sprintf(`{"priority":60,
		"summary":"Fast payouts %s and a new wildcard.",
		"reasons":["Bounties of 100%s500 USD","Open scope%sno rate limits"],
		"angles":["Start with %s api hosts"],
		"risks":["Slow triage %s"],
		"assets":[{"identifier":"api.acme.test","interest":"high","note":"Auth%sheavy API"}]}`,
		testEm, testEn, testEm, testEm, testEm, testEm)
	got := mustParse(t, reply, parseTestInput())

	all := []string{got.Summary}
	all = append(all, got.Reasons...)
	all = append(all, got.Angles...)
	all = append(all, got.Risks...)
	all = append(all, got.Assets[0].Note)
	for _, text := range all {
		assertNoDashes(t, "parsed text", text)
	}
	if got.Summary != "Fast payouts, and a new wildcard." {
		t.Errorf("summary = %q", got.Summary)
	}
	if got.Reasons[0] != "Bounties of 100-500 USD" || got.Reasons[1] != "Open scope, no rate limits" {
		t.Errorf("reasons = %q", got.Reasons)
	}
	if got.Angles[0] != "Start with, api hosts" {
		t.Errorf("angles = %q", got.Angles)
	}
	if got.Risks[0] != "Slow triage" {
		t.Errorf("risks = %q", got.Risks)
	}
	if got.Assets[0].Note != "Auth, heavy API" {
		t.Errorf("note = %q", got.Assets[0].Note)
	}
}

func TestScrubDashes(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"no dash":                {"plain text", "plain text"},
		"spaced em":              {"a " + testEm + " b", "a, b"},
		"tight em":               {"a" + testEm + "b", "a, b"},
		"spaced en":              {"a " + testEn + " b", "a, b"},
		"tight en word compound": {"Ukraine" + testEn + "Russia", "Ukraine-Russia"},
		"numeric range":          {"5" + testEn + "10 days", "5-10 days"},
		"spaced numeric range":   {"5 " + testEn + " 10 days", "5-10 days"},
		"leading":                {testEm + " leading", "leading"},
		"trailing":               {"trailing " + testEm, "trailing"},
		"after comma":            {"first, " + testEm + " second", "first, second"},
		"before period":          {"end " + testEm + ".", "end."},
		"several":                {"a " + testEm + " b " + testEm + " c", "a, b, c"},
		"horizontal bar":         {"a \u2015 b", "a, b"},
		"only a dash":            {testEm, ""},
		"hyphen untouched":       {"well-known - kept", "well-known - kept"},
		"minus sign untouched":   {"temp \u2212 5", "temp \u2212 5"},
	} {
		if got := ScrubDashes(tc.in); got != tc.want {
			t.Errorf("%s: ScrubDashes(%q) = %q, want %q", name, tc.in, got, tc.want)
		}
	}
}

func TestParseInsightResultAlwaysEncodesArrays(t *testing.T) {
	got := mustParse(t, `{"priority":60,"summary":"ok"}`, parseTestInput())
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"reasons":[]`, `"angles":[]`, `"risks":[]`, `"assets":[]`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("wire JSON lacks %s: %s", want, raw)
		}
	}
}

func TestParseInsightFieldNamesAreCaseInsensitive(t *testing.T) {
	got := mustParse(t, `{"Priority":71,"Verdict":"worth_a_look","Summary":"ok","Reasons":["r"]}`, parseTestInput())
	if got.Priority != 71 || got.Summary != "ok" || len(got.Reasons) != 1 {
		t.Fatalf("parsed %+v", got)
	}
}

func TestParseInsightBoundsWorkOnHostileReplies(t *testing.T) {
	// A reply made of opening braces must not turn the scan quadratic or panic.
	reply := strings.Repeat("{", 200000) + validReply
	if _, err := ParseInsight(reply, parseTestInput()); err == nil {
		t.Fatal("expected an error for a reply that never yields an object inside the scan limit")
	}
	reply = strings.Repeat("{x ", 100) + validReply
	if _, err := ParseInsight(reply, parseTestInput()); err == nil {
		t.Fatal("expected an error when the object sits past the candidate limit")
	}
}

// A long summary must end on a sentence, not in the middle of a thought. The model is told
// to stay under 280 characters and sometimes does not; cutting at the limit left cards
// ending "so the new surface is real but...".
func TestTruncateTextPrefersASentenceBoundary(t *testing.T) {
	long := "Epic Games pays well but only one fresh asset appeared this week. " +
		"Triage and response times are unreported, and competition is not measured, so the new surface is real but narrow and probably crowded by other researchers."
	got := truncateText(long, 120)
	if got != "Epic Games pays well but only one fresh asset appeared this week." {
		t.Errorf("want the first full sentence, got %q", got)
	}
	if strings.HasSuffix(got, "...") {
		t.Errorf("a clean sentence cut must not carry an ellipsis: %q", got)
	}

	// No usable boundary: cut at a word and mark it.
	run := strings.Repeat("alpha ", 60)
	got = truncateText(run, 50)
	if !strings.HasSuffix(got, "...") || utf8.RuneCountInString(got) > 50 {
		t.Errorf("fallback cut = %q (%d runes)", got, utf8.RuneCountInString(got))
	}
	if strings.Contains(got, "alph...") || strings.HasSuffix(strings.TrimSuffix(got, "..."), "alp") {
		t.Errorf("the fallback must not split a word: %q", got)
	}

	// A first sentence that keeps too little of the text is not worth cutting back to.
	tiny := "Ok. " + strings.Repeat("word ", 80)
	if got = truncateText(tiny, 100); got == "Ok." {
		t.Errorf("cut back to a 3 character sentence: %q", got)
	}

	// Short text is untouched.
	if got = truncateText("Short and fine.", 280); got != "Short and fine." {
		t.Errorf("short text changed: %q", got)
	}
}
