package programs

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

var insightTestNow = time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)

func sampleInsightSource() InsightSource {
	launched := time.Date(2024, 3, 9, 15, 4, 5, 0, time.UTC)
	return InsightSource{
		ProgramID:          42,
		Platform:           "hackerone",
		Name:               "Acme Corp",
		Handle:             "acme",
		SubmissionState:    "open",
		OffersBounties:     true,
		OpenScope:          true,
		StartedAcceptingAt: &launched,
		WindowDays:         7,
		Score: ComputeScore(ScoreInput{
			Platform: "hackerone", FreshScope: 3, FreshBountyScope: 2, TotalScope: 40, OffersBounties: true,
			OpenScope: true, SubmissionState: "open", AverageBounty: 1200, FirstResponseDays: 1.5,
			BountyTimeDays: 14, Competitiveness: "TOP_25_PERCENT", ResponseEfficiencyPct: 92,
		}),
		BountyTable: BountyTable{Currency: "USD", Rows: []BountyRow{
			{Severity: "Critical", Range: true, Min: 2000, Max: 10000},
			{Severity: "low", Amount: 100},
		}},
		Stats: &ProgramStats{
			CapturedAt: insightTestNow, ReportsReceived90d: 40, ResolvedReportCount: 300,
			AverageBountyLower: 400, AverageBountyUpper: 1200, FirstResponseDays: 1.5, BountyTimeDays: 14,
			ResponseEfficiencyPct: 92, Competitiveness: "TOP_25_PERCENT",
		},
		TotalScope:       40,
		FreshScope:       3,
		FreshBountyScope: 2,
		FreshAssets: []InsightAssetSource{
			{Type: "WILDCARD", Identifier: "*.acme.test", MaxSeverity: "critical", Bounty: true, AddedAt: insightTestNow.Add(-2 * time.Hour), AddedSource: "platform"},
			{Type: "URL", Identifier: "api.acme.test", MaxSeverity: "high", Bounty: true, AddedAt: insightTestNow.Add(-26 * time.Hour), AddedSource: "platform"},
			{Type: "SMART_CONTRACT", Identifier: "0xAbC123", MaxSeverity: "critical", Bounty: false, AddedAt: insightTestNow.Add(-50 * time.Hour), AddedSource: "observed"},
		},
		History: []InsightHistorySource{
			{Kind: EventScopeChanged, Summary: "3 assets added", OccurredAt: insightTestNow.Add(-2 * time.Hour)},
			{Kind: EventBountyChanged, Summary: "bounty table changed", OccurredAt: insightTestNow.Add(-3 * 24 * time.Hour)},
		},
		HistorySince: insightTestNow.AddDate(0, 0, -7),
		Policy:       "Please do not run automated scanners.\n\nTesting is limited to the listed assets.",
	}
}

func TestInputHashIsStable(t *testing.T) {
	first := InputHash(BuildInsightInput(sampleInsightSource()))
	second := InputHash(BuildInsightInput(sampleInsightSource()))
	if first != second {
		t.Fatalf("the same program state hashed differently: %s vs %s", first, second)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(first) {
		t.Fatalf("hash %q is not a sha256 hex digest", first)
	}
}

func TestInputHashIgnoresListOrderAndStatsCaptureTime(t *testing.T) {
	base := BuildInsightInput(sampleInsightSource())

	shuffled := sampleInsightSource()
	shuffled.FreshAssets[0], shuffled.FreshAssets[2] = shuffled.FreshAssets[2], shuffled.FreshAssets[0]
	shuffled.History[0], shuffled.History[1] = shuffled.History[1], shuffled.History[0]
	if InputHash(BuildInsightInput(shuffled)) != InputHash(base) {
		t.Fatal("the order the caller listed assets and history in changed the hash")
	}

	recaptured := sampleInsightSource()
	recaptured.Stats.CapturedAt = insightTestNow.Add(36 * time.Hour)
	if InputHash(BuildInsightInput(recaptured)) != InputHash(base) {
		t.Fatal("the stats capture time is volatile and must not change the hash")
	}
}

func TestInputHashChangesWithEveryFactTheModelSees(t *testing.T) {
	base := InputHash(BuildInsightInput(sampleInsightSource()))
	mutations := map[string]func(*InsightSource){
		"submission state": func(s *InsightSource) { s.SubmissionState = "paused" },
		"bounties":         func(s *InsightSource) { s.OffersBounties = false },
		"window":           func(s *InsightSource) { s.WindowDays = 14 },
		"fresh scope":      func(s *InsightSource) { s.FreshScope = 4 },
		"total scope":      func(s *InsightSource) { s.TotalScope = 41 },
		"new asset": func(s *InsightSource) {
			s.FreshAssets = append(s.FreshAssets, InsightAssetSource{Type: "URL", Identifier: "new.acme.test", AddedAt: insightTestNow, AddedSource: "observed"})
		},
		"asset severity": func(s *InsightSource) { s.FreshAssets[1].MaxSeverity = "critical" },
		"policy":         func(s *InsightSource) { s.Policy += " New rule." },
		"bounty table":   func(s *InsightSource) { s.BountyTable.Rows[1].Amount = 150 },
		"stats":          func(s *InsightSource) { s.Stats.ReportsReceived90d++ },
		"history":        func(s *InsightSource) { s.History[0].Summary = "4 assets added" },
		"score":          func(s *InsightSource) { s.Score.Value++ },
		"name":           func(s *InsightSource) { s.Name = "Acme Corporation" },
	}
	for name, mutate := range mutations {
		src := sampleInsightSource()
		mutate(&src)
		if InputHash(BuildInsightInput(src)) == base {
			t.Errorf("changing the %s did not change the hash", name)
		}
	}
}

func TestInputHashTreatsNilAndEmptyListsAlike(t *testing.T) {
	nilLists := InsightInput{Platform: "hackerone", Handle: "acme", WindowDays: 7}
	emptyLists := InsightInput{
		Platform: "hackerone", Handle: "acme", WindowDays: 7,
		HuntScore:   InsightScore{Factors: []InsightScoreFactor{}},
		BountyTable: []InsightBountyRow{}, FreshAssets: []InsightFreshAsset{}, RecentHistory: []InsightHistory{},
	}
	if InputHash(nilLists) != InputHash(emptyLists) {
		t.Fatal("a nil list and an empty list must hash the same")
	}
}

func TestBuildInsightInputCapsAndOrdersAssetsAndHistory(t *testing.T) {
	src := sampleInsightSource()
	src.FreshAssets = nil
	for i := 0; i < 30; i++ {
		src.FreshAssets = append(src.FreshAssets, InsightAssetSource{
			Type: "URL", Identifier: fmt.Sprintf("host-%02d.acme.test", i), Bounty: true,
			AddedAt: insightTestNow.Add(-time.Duration(i) * time.Hour), AddedSource: "platform",
		})
	}
	// A repeated identifier must collapse to one entry.
	src.FreshAssets = append(src.FreshAssets, src.FreshAssets[0])

	src.History = nil
	for i := 0; i < 8; i++ {
		src.History = append(src.History, InsightHistorySource{
			Kind: EventScopeChanged, Summary: fmt.Sprintf("change %d", i), OccurredAt: insightTestNow.Add(-time.Duration(i) * time.Hour),
		})
	}
	src.History = append(src.History,
		InsightHistorySource{Kind: "scope_baselined", Summary: "baseline capture", OccurredAt: insightTestNow, Baseline: true},
		InsightHistorySource{Kind: EventPolicyChanged, Summary: "older than the window", OccurredAt: insightTestNow.AddDate(0, 0, -30)},
	)

	in := BuildInsightInput(src)
	if len(in.FreshAssets) != InsightMaxFreshAssets {
		t.Fatalf("fresh assets = %d, want the cap of %d", len(in.FreshAssets), InsightMaxFreshAssets)
	}
	if in.FreshAssets[0].Identifier != "host-00.acme.test" || in.FreshAssets[InsightMaxFreshAssets-1].Identifier != "host-24.acme.test" {
		t.Fatalf("fresh assets are not the 25 newest, newest first: first=%s last=%s",
			in.FreshAssets[0].Identifier, in.FreshAssets[InsightMaxFreshAssets-1].Identifier)
	}
	if len(in.RecentHistory) != InsightMaxHistory {
		t.Fatalf("history = %d, want the cap of %d", len(in.RecentHistory), InsightMaxHistory)
	}
	for i, h := range in.RecentHistory {
		if want := fmt.Sprintf("change %d", i); h.Summary != want {
			t.Fatalf("history[%d] = %q, want %q (newest first, baseline and out of window entries left out)", i, h.Summary, want)
		}
	}
}

func TestBuildInsightInputPolicyExcerpt(t *testing.T) {
	src := sampleInsightSource()
	in := BuildInsightInput(src)
	if in.PolicyExcerpt != "Please do not run automated scanners. Testing is limited to the listed assets." {
		t.Fatalf("whitespace was not collapsed: %q", in.PolicyExcerpt)
	}
	if in.PolicyTruncated {
		t.Fatal("a short policy must not be flagged as truncated")
	}

	// Multi-byte characters count as characters, so the cut never splits one.
	src.Policy = strings.Repeat("\u00e9", 3000)
	in = BuildInsightInput(src)
	if got := len([]rune(in.PolicyExcerpt)); got != InsightPolicyChars {
		t.Fatalf("policy excerpt = %d characters, want %d", got, InsightPolicyChars)
	}
	if !in.PolicyTruncated {
		t.Fatal("a cut policy must be flagged as truncated")
	}

	src.Policy = strings.Repeat("a", InsightPolicyChars)
	if in = BuildInsightInput(src); in.PolicyTruncated {
		t.Fatal("a policy of exactly the limit is not truncated")
	}
}

func TestInputJSONCarriesNoVolatileFields(t *testing.T) {
	raw := string(canonicalInputJSON(BuildInsightInput(sampleInsightSource())))
	for _, banned := range []string{`"now"`, `"captured_at"`, `"generated_at"`, `"program_id"`, `"stale"`} {
		if strings.Contains(raw, banned) {
			t.Errorf("canonical input contains the volatile or internal field %s", banned)
		}
	}
	for _, want := range []string{`"platform":"hackerone"`, `"launched":"2024-03-09"`, `"window_days":7`, `"offers_bounties":true`,
		`"fresh_scope":3`, `"fresh_bounty_scope":2`, `"total_scope":40`, `"bounty_currency":"USD"`} {
		if !strings.Contains(raw, want) {
			t.Errorf("canonical input is missing %s", want)
		}
	}
}

func TestBuildInsightInputHandlesMissingOptionalFacts(t *testing.T) {
	in := BuildInsightInput(InsightSource{Platform: "hackenproof", Name: "Bare", Handle: "bare", WindowDays: 14})
	if in.PublicStats != nil {
		t.Fatal("no stats were published, so none may be invented")
	}
	if in.Launched != "" {
		t.Fatalf("launched = %q, want empty when the platform gave no date", in.Launched)
	}
	if in.FreshAssets == nil || in.RecentHistory == nil || in.BountyTable == nil || in.HuntScore.Factors == nil {
		t.Fatal("every list must be non-nil so it encodes as an array")
	}
	raw := string(canonicalInputJSON(in))
	if strings.Contains(raw, "public_stats") || strings.Contains(raw, "launched") {
		t.Fatalf("absent facts must be omitted, got %s", raw)
	}
}

func TestBuildInsightInputBountyRowsAndFactorReasons(t *testing.T) {
	in := BuildInsightInput(sampleInsightSource())
	if len(in.BountyTable) != 2 || in.BountyTable[0].Severity != "critical" || in.BountyTable[0].Min != 2000 || in.BountyTable[0].Max != 10000 {
		t.Fatalf("range row not carried over: %+v", in.BountyTable)
	}
	if in.BountyTable[1].Amount != 100 || in.BountyTable[1].Min != 0 {
		t.Fatalf("fixed row not carried over: %+v", in.BountyTable[1])
	}
	if len(in.HuntScore.Factors) != 5 {
		t.Fatalf("factors = %d, want all five with their reasons", len(in.HuntScore.Factors))
	}
	for _, f := range in.HuntScore.Factors {
		if f.Reason == "" || f.MaxPoints <= 0 {
			t.Fatalf("factor %+v lost its reason or weight", f)
		}
	}
}
