package programs

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

// mustFactor returns the named factor, failing the test when it is missing.
func mustFactor(t *testing.T, score HuntScore, name string) ScoreFactor {
	t.Helper()
	for _, f := range score.Factors {
		if f.Name == name {
			return f
		}
	}
	t.Fatalf("score has no %q factor: %+v", name, score.Factors)
	return ScoreFactor{}
}

func TestComputeScoreEmptyProgram(t *testing.T) {
	score := ComputeScore(ScoreInput{})

	if len(score.Factors) != 5 {
		t.Fatalf("factors = %d, want 5", len(score.Factors))
	}
	if score.Band != bandCold {
		t.Errorf("band = %q, want %q for a program with no data", score.Band, bandCold)
	}
	if score.Value < 0 || score.Value > 19 {
		t.Errorf("value = %d, want a low score in the cold band", score.Value)
	}
	for _, f := range score.Factors {
		if math.IsNaN(f.Points) || math.IsInf(f.Points, 0) {
			t.Fatalf("%s points = %v, want a finite number", f.Name, f.Points)
		}
		if f.Reason == "" {
			t.Fatalf("%s has no reason", f.Name)
		}
	}
	for _, name := range []string{factorFreshScope, factorPayout, factorAccessShape} {
		if got := mustFactor(t, score, name).Points; got != 0 {
			t.Errorf("%s points = %v, want 0 when the program has no data", name, got)
		}
	}
	if got := SumPoints(score.Factors); math.Abs(got-float64(score.Value)) > 0.5 {
		t.Errorf("SumPoints = %v, value = %d, want them within rounding distance", got, score.Value)
	}
}

func TestFreshScopeMonotonic(t *testing.T) {
	base := ScoreInput{
		Platform:                 PlatformHackerOne,
		OffersBounties:           true,
		OpenScope:                true,
		SubmissionState:          submissionStateOpen,
		AverageBounty:            1500,
		FirstResponseDays:        2,
		BountyTimeDays:           14,
		Competitiveness:          "TOP_25_PERCENT",
		ResponseEfficiencyPct:    40,
		PlatformMedianFreshScope: 4,
	}

	var points []float64
	prevValue := -1
	for _, fresh := range []int{0, 1, 5, 50} {
		in := base
		in.FreshScope = fresh
		in.FreshBountyScope = fresh / 2
		score := ComputeScore(in)
		freshFactor := mustFactor(t, score, factorFreshScope)
		if score.Value < prevValue {
			t.Fatalf("fresh scope %d scored %d, lower than the previous step %d", fresh, score.Value, prevValue)
		}
		prevValue = score.Value
		points = append(points, freshFactor.Points)
	}

	for i := 1; i < len(points); i++ {
		if points[i] <= points[i-1] {
			t.Fatalf("fresh scope points %v are not increasing with fresh scope", points)
		}
	}
}

func TestFreshScopePlatformRelative(t *testing.T) {
	const fresh = 6
	quiet := ComputeScore(ScoreInput{FreshScope: fresh, PlatformMedianFreshScope: 3})
	busy := ComputeScore(ScoreInput{FreshScope: fresh, PlatformMedianFreshScope: 60})

	quietFactor := mustFactor(t, quiet, factorFreshScope)
	busyFactor := mustFactor(t, busy, factorFreshScope)
	if quietFactor.Points <= busyFactor.Points {
		t.Errorf("points = %v at a median of 3 and %v at a median of 60, want the quieter platform to score higher", quietFactor.Points, busyFactor.Points)
	}
	if quiet.Value <= busy.Value {
		t.Errorf("value = %d at a median of 3 and %d at a median of 60, want the quieter platform to score higher", quiet.Value, busy.Value)
	}
	if !strings.Contains(quietFactor.Reason, "the platform median") {
		t.Errorf("reason = %q, want it to mention the platform median", quietFactor.Reason)
	}
	if !strings.Contains(busyFactor.Reason, "0.1x") {
		t.Errorf("reason = %q, want it to state the 0.1x multiple", busyFactor.Reason)
	}
}

func TestCompetitionTiers(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want float64
	}{
		{name: "top 1", raw: "TOP_1_PERCENT", want: 20},
		{name: "top 5", raw: "TOP_5_PERCENT", want: 17},
		{name: "top 10", raw: "TOP_10_PERCENT", want: 14},
		{name: "top 10 lower case", raw: "top_10_percent", want: 14},
		{name: "top 10 mixed case", raw: " Top_10_Percent ", want: 14},
		{name: "top 25", raw: "TOP_25_PERCENT", want: 10},
		{name: "top 50", raw: "TOP_50_PERCENT", want: 6},
		{name: "bottom 50", raw: "BOTTOM_50_PERCENT", want: 2},
		{name: "empty", raw: "", want: 8},
		{name: "garbage", raw: "SOMETHING_ELSE", want: 8},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score := ComputeScore(ScoreInput{Competitiveness: tt.raw})
			if got := mustFactor(t, score, factorCompetition).Points; got != tt.want {
				t.Errorf("points = %v, want %v", got, tt.want)
			}
		})
	}

	t.Run("better percentile never scores lower", func(t *testing.T) {
		order := []string{
			"BOTTOM_50_PERCENT",
			"TOP_50_PERCENT",
			"TOP_25_PERCENT",
			"TOP_10_PERCENT",
			"TOP_5_PERCENT",
			"TOP_1_PERCENT",
		}
		prevPoints := -1.0
		prevValue := -1
		for _, raw := range order {
			score := ComputeScore(ScoreInput{Competitiveness: raw, ResponseEfficiencyPct: 70})
			points := mustFactor(t, score, factorCompetition).Points
			if points < prevPoints {
				t.Fatalf("%s scored %v, lower than the less contested percentile before it (%v)", raw, points, prevPoints)
			}
			if score.Value < prevValue {
				t.Fatalf("%s total score %d, lower than the less contested percentile before it (%d)", raw, score.Value, prevValue)
			}
			prevPoints, prevValue = points, score.Value
		}
	})

	t.Run("unknown says the platform does not report it", func(t *testing.T) {
		score := ComputeScore(ScoreInput{Competitiveness: "NOT_A_TIER"})
		reason := mustFactor(t, score, factorCompetition).Reason
		if !strings.Contains(reason, "does not report") {
			t.Errorf("reason = %q, want it to say the platform does not report competition", reason)
		}
	})
}

func TestResponsiveness(t *testing.T) {
	tests := []struct {
		name   string
		first  float64
		bounty float64
		want   float64
	}{
		{name: "same day", first: 1, bounty: 3, want: 15},
		{name: "week", first: 7, bounty: 7, want: 9},
		{name: "month", first: 14, bounty: 30, want: 4.5},
		{name: "slow", first: 30, bounty: 200, want: 1.5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score := ComputeScore(ScoreInput{FirstResponseDays: tt.first, BountyTimeDays: tt.bounty})
			if got := mustFactor(t, score, factorResponsiveness).Points; math.Abs(got-tt.want) > 1e-9 {
				t.Errorf("points = %v, want %v", got, tt.want)
			}
		})
	}

	t.Run("fast beats unknown beats slow", func(t *testing.T) {
		fast := ComputeScore(ScoreInput{FirstResponseDays: 1, BountyTimeDays: 3})
		unknown := ComputeScore(ScoreInput{})
		slow := ComputeScore(ScoreInput{FirstResponseDays: 20, BountyTimeDays: 120})

		fastPoints := mustFactor(t, fast, factorResponsiveness).Points
		unknownPoints := mustFactor(t, unknown, factorResponsiveness).Points
		slowPoints := mustFactor(t, slow, factorResponsiveness).Points
		if !(fastPoints > unknownPoints && unknownPoints > slowPoints) {
			t.Fatalf("points fast=%v unknown=%v slow=%v, want fast > unknown > slow", fastPoints, unknownPoints, slowPoints)
		}
		if !(fast.Value > unknown.Value && unknown.Value > slow.Value) {
			t.Fatalf("value fast=%d unknown=%d slow=%d, want fast > unknown > slow", fast.Value, unknown.Value, slow.Value)
		}
		if reason := mustFactor(t, unknown, factorResponsiveness).Reason; !strings.Contains(reason, "not reported") {
			t.Errorf("reason = %q, want it to say the times are not reported", reason)
		}
		if reason := mustFactor(t, slow, factorResponsiveness).Reason; !strings.Contains(reason, "20 days") || !strings.Contains(reason, "120 days") {
			t.Errorf("reason = %q, want it to name both times in days", reason)
		}
	})
}

func TestPayout(t *testing.T) {
	payout := func(t *testing.T, in ScoreInput) float64 {
		t.Helper()
		return mustFactor(t, ComputeScore(in), factorPayout).Points
	}

	t.Run("no bounties scores below a rich program", func(t *testing.T) {
		noBounties := ComputeScore(ScoreInput{OffersBounties: false, AverageBounty: 8000})
		rich := ComputeScore(ScoreInput{OffersBounties: true, AverageBounty: 8000})
		if got := mustFactor(t, noBounties, factorPayout).Points; got != 0 {
			t.Errorf("points = %v, want 0 when no bounties are offered", got)
		}
		if !(noBounties.Value < rich.Value) {
			t.Errorf("value = %d without bounties and %d with them, want the bounty paying program higher", noBounties.Value, rich.Value)
		}
	})

	t.Run("unknown average is neutral low", func(t *testing.T) {
		unknown := ComputeScore(ScoreInput{OffersBounties: true})
		rich := ComputeScore(ScoreInput{OffersBounties: true, AverageBounty: 8000})
		if got := mustFactor(t, unknown, factorPayout).Points; got != 0 {
			t.Errorf("points = %v, want 0 when the average is unknown", got)
		}
		if !(unknown.Value < rich.Value) {
			t.Errorf("value = %d with no average and %d with 8000, want the published bounty higher", unknown.Value, rich.Value)
		}
	})

	t.Run("absolute anchors without a median", func(t *testing.T) {
		tests := []struct {
			avg  float64
			want float64
		}{
			{avg: 100, want: 5},
			{avg: 250, want: 10},
			{avg: 999, want: 10},
			{avg: 1000, want: 15},
			{avg: 2999, want: 15},
			{avg: 3000, want: 20},
		}
		for _, tt := range tests {
			if got := payout(t, ScoreInput{OffersBounties: true, AverageBounty: tt.avg}); got != tt.want {
				t.Errorf("average %v earned %v points, want %v", tt.avg, got, tt.want)
			}
		}
	})

	t.Run("median relative beats absolute", func(t *testing.T) {
		median := payout(t, ScoreInput{OffersBounties: true, AverageBounty: 1000, PlatformMedianAvgBounty: 4000})
		absolute := payout(t, ScoreInput{OffersBounties: true, AverageBounty: 1000})
		if !(median < absolute) {
			t.Errorf("points = %v against a 4000 median and %v with no median, want the median comparison lower", median, absolute)
		}
	})
}

func TestScoreBandThresholds(t *testing.T) {
	tests := []struct {
		value int
		want  string
	}{
		{value: 0, want: bandCold},
		{value: 19, want: bandCold},
		{value: 20, want: bandThin},
		{value: 44, want: bandThin},
		{value: 45, want: bandGood},
		{value: 69, want: bandGood},
		{value: 70, want: bandPrime},
		{value: 100, want: bandPrime},
	}
	for _, tt := range tests {
		if got := ScoreBand(tt.value); got != tt.want {
			t.Errorf("ScoreBand(%d) = %q, want %q", tt.value, got, tt.want)
		}
	}
	if got := ScoreBand(-5); got != bandCold {
		t.Errorf("ScoreBand(-5) = %q, want %q", got, bandCold)
	}
	if got := ScoreBand(101); got != bandPrime {
		t.Errorf("ScoreBand(101) = %q, want %q", got, bandPrime)
	}
}

func TestScoreFactorShape(t *testing.T) {
	score := ComputeScore(ScoreInput{
		Platform:                 PlatformHackerOne,
		FreshScope:               9,
		FreshBountyScope:         4,
		TotalScope:               40,
		OffersBounties:           true,
		OpenScope:                true,
		SubmissionState:          "Open",
		AverageBounty:            1800,
		FirstResponseDays:        2,
		BountyTimeDays:           21,
		Competitiveness:          "top_10_percent",
		ResponseEfficiencyPct:    80,
		PlatformMedianFreshScope: 6,
		PlatformMedianAvgBounty:  1200,
	})

	wantNames := []string{factorFreshScope, factorPayout, factorCompetition, factorResponsiveness, factorAccessShape}
	wantWeights := []float64{freshScopeWeight, payoutWeight, competitionWeight, responsivenessWeight, accessShapeWeight}

	if len(score.Factors) != len(wantNames) {
		t.Fatalf("factors = %d, want %d", len(score.Factors), len(wantNames))
	}
	var weights float64
	for i, f := range score.Factors {
		if f.Name != wantNames[i] {
			t.Errorf("factor %d = %q, want %q", i, f.Name, wantNames[i])
		}
		if f.MaxPoints != wantWeights[i] {
			t.Errorf("%s max points = %v, want %v", f.Name, f.MaxPoints, wantWeights[i])
		}
		weights += f.MaxPoints
		if f.Points < 0 || f.Points > f.MaxPoints {
			t.Errorf("%s points = %v, want within [0, %v]", f.Name, f.Points, f.MaxPoints)
		}
		if f.Reason == "" || !strings.HasSuffix(f.Reason, ".") {
			t.Errorf("%s reason = %q, want one sentence ending in a period", f.Name, f.Reason)
		}
		for _, r := range f.Reason {
			if r > 127 {
				t.Errorf("%s reason = %q, want ASCII punctuation only", f.Name, f.Reason)
				break
			}
		}
		if strings.ContainsAny(f.Reason, "\u2014\u2013") {
			t.Errorf("%s reason = %q, want no dash characters", f.Name, f.Reason)
		}
	}
	if weights != maxHuntScore {
		t.Errorf("factor weights sum to %v, want %v", weights, maxHuntScore)
	}
	if score.Value < 70 {
		t.Errorf("value = %d for a well stocked program, want prime", score.Value)
	}
	if score.Band != ScoreBand(score.Value) {
		t.Errorf("band = %q, want %q for value %d", score.Band, ScoreBand(score.Value), score.Value)
	}
}

func TestComputeScoreDeterministic(t *testing.T) {
	in := ScoreInput{
		Platform:                 PlatformHackerOne,
		FreshScope:               12,
		FreshBountyScope:         7,
		TotalScope:               33,
		OffersBounties:           true,
		OpenScope:                true,
		SubmissionState:          submissionStateOpen,
		AverageBounty:            2400,
		FirstResponseDays:        1.5,
		BountyTimeDays:           9,
		Competitiveness:          "TOP_5_PERCENT",
		ResponseEfficiencyPct:    60,
		PlatformMedianFreshScope: 5,
		PlatformMedianAvgBounty:  1100,
	}
	if first, second := ComputeScore(in), ComputeScore(in); !reflect.DeepEqual(first, second) {
		t.Fatalf("two calls differ:\n%+v\n%+v", first, second)
	}
}

func TestComputeScoreHostileInputs(t *testing.T) {
	tests := []struct {
		name string
		in   ScoreInput
	}{
		{
			name: "negative counters",
			in:   ScoreInput{FreshScope: -3, FreshBountyScope: -9, TotalScope: -2, ResponseEfficiencyPct: -40},
		},
		{
			name: "not a number bounty",
			in:   ScoreInput{OffersBounties: true, AverageBounty: math.NaN(), PlatformMedianAvgBounty: math.Inf(1)},
		},
		{
			name: "infinite times",
			in:   ScoreInput{FirstResponseDays: math.Inf(1), BountyTimeDays: math.Inf(-1)},
		},
		{
			name: "not a number times",
			in:   ScoreInput{FirstResponseDays: math.NaN(), BountyTimeDays: math.NaN()},
		},
		{
			name: "not a number medians",
			in:   ScoreInput{FreshScope: 4, PlatformMedianFreshScope: math.NaN(), PlatformMedianAvgBounty: math.Inf(-1)},
		},
		{
			name: "bounty eligible above fresh",
			in:   ScoreInput{FreshScope: 2, FreshBountyScope: 999, OffersBounties: true, AverageBounty: math.Inf(1), TotalScope: 5},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score := ComputeScore(tt.in)
			if score.Value < 0 || score.Value > maxHuntScore {
				t.Fatalf("value = %d, want within 0..100", score.Value)
			}
			if score.Band != ScoreBand(score.Value) {
				t.Fatalf("band = %q, want %q for value %d", score.Band, ScoreBand(score.Value), score.Value)
			}
			for _, f := range score.Factors {
				if math.IsNaN(f.Points) || math.IsInf(f.Points, 0) {
					t.Fatalf("%s points = %v, want a finite number", f.Name, f.Points)
				}
				if f.Points < 0 || f.Points > f.MaxPoints {
					t.Fatalf("%s points = %v, want within [0, %v]", f.Name, f.Points, f.MaxPoints)
				}
				for _, r := range f.Reason {
					if r > 127 {
						t.Fatalf("%s reason = %q, want ASCII punctuation only", f.Name, f.Reason)
					}
				}
			}
			total := SumPoints(score.Factors)
			if math.IsNaN(total) || math.IsInf(total, 0) {
				t.Fatalf("SumPoints = %v, want a finite number", total)
			}
		})
	}
}

func TestSumPointsMatchesValue(t *testing.T) {
	tests := []struct {
		name string
		in   ScoreInput
	}{
		{name: "empty", in: ScoreInput{}},
		{
			name: "mid program",
			in: ScoreInput{
				FreshScope: 3, FreshBountyScope: 1, TotalScope: 12,
				OffersBounties: true, AverageBounty: 900,
				FirstResponseDays: 4, BountyTimeDays: 25,
				Competitiveness: "TOP_50_PERCENT", ResponseEfficiencyPct: 55,
			},
		},
		{
			name: "prime program",
			in: ScoreInput{
				FreshScope: 20, FreshBountyScope: 20, TotalScope: 60,
				OffersBounties: true, OpenScope: true, SubmissionState: submissionStateOpen,
				AverageBounty: 6000, FirstResponseDays: 1, BountyTimeDays: 5,
				Competitiveness: "TOP_1_PERCENT", ResponseEfficiencyPct: 100,
				PlatformMedianFreshScope: 4, PlatformMedianAvgBounty: 1500,
			},
		},
		{
			name: "paused program",
			in: ScoreInput{
				FreshScope: 2, TotalScope: 8, OffersBounties: true,
				AverageBounty: 400, SubmissionState: submissionStatePaused,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score := ComputeScore(tt.in)
			total := SumPoints(score.Factors)
			if total < 0 || total > maxHuntScore {
				t.Fatalf("SumPoints = %v, want within 0..100", total)
			}
			if diff := math.Abs(total - float64(score.Value)); diff > 0.5 {
				t.Fatalf("SumPoints = %v and value = %d, want within 0.5", total, score.Value)
			}
			if score.Value > maxHuntScore {
				t.Fatalf("value = %d, want at most %v", score.Value, maxHuntScore)
			}
		})
	}
}

// The reason text must name the window the count was taken over: a 30 day board
// printing "this week" misleads the reader and the model that reads these reasons.
func TestFreshScopeReasonNamesTheWindow(t *testing.T) {
	cases := []struct {
		days int
		want string
	}{
		{0, "this week"}, // unset keeps the historical 7 day wording
		{7, "this week"},
		{14, "in the last 14 days"},
		{30, "in the last 30 days"},
	}
	for _, c := range cases {
		score := ComputeScore(ScoreInput{FreshScope: 3, PlatformMedianFreshScope: 3, WindowDays: c.days})
		reason := score.Factors[0].Reason
		if !strings.Contains(reason, c.want) {
			t.Errorf("window %d: reason %q must contain %q", c.days, reason, c.want)
		}
		empty := ComputeScore(ScoreInput{WindowDays: c.days}).Factors[0].Reason
		if !strings.Contains(empty, c.want) {
			t.Errorf("window %d: empty reason %q must contain %q", c.days, empty, c.want)
		}
	}
}
