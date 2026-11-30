package programs

import (
	"fmt"
	"math"
	"strings"
)

// ScoreFactor is one weighted contribution to a HuntScore.
type ScoreFactor struct {
	Name      string  `json:"name"`       // short label, e.g. "Fresh scope"
	Points    float64 `json:"points"`     // earned points
	MaxPoints float64 `json:"max_points"` // factor weight
	Reason    string  `json:"reason"`     // one human sentence, why these points
}

// HuntScore is the computed score for one program.
type HuntScore struct {
	Value   int           `json:"value"` // 0..100, rounded
	Band    string        `json:"band"`  // "prime", "good", "thin", "cold"
	Factors []ScoreFactor `json:"factors"`
}

// ScoreInput is everything the score needs about one program. Zero values mean
// "unknown" and must degrade the score, never invent data.
type ScoreInput struct {
	Platform string
	// WindowDays is the window FreshScope was counted over; 0 means the usual 7 days.
	// It only shapes the wording of the reasons.
	WindowDays               int
	FreshScope               int // scope entries really added inside the window
	FreshBountyScope         int // of those, entries eligible for bounty
	TotalScope               int // active scope entries
	OffersBounties           bool
	OpenScope                bool
	SubmissionState          string  // "open", "paused", ...
	AverageBounty            float64 // upper bound of the average bounty, 0 = unknown
	FirstResponseDays        float64 // 0 = unknown
	BountyTimeDays           float64 // 0 = unknown
	Competitiveness          string  // platform percentile enum, e.g. "TOP_10_PERCENT"
	ResponseEfficiencyPct    int     // 0..100, 0 = unknown
	PlatformMedianFreshScope float64 // median FreshScope on this platform, 0 = unknown
	PlatformMedianAvgBounty  float64 // median AverageBounty on this platform, 0 = unknown
}

// HuntScore factor names, in the order ComputeScore returns them.
const (
	factorFreshScope     = "Fresh scope"
	factorPayout         = "Payout"
	factorCompetition    = "Competition"
	factorResponsiveness = "Responsiveness"
	factorAccessShape    = "Access shape"
)

// Factor weights. They add up to 100 so a flawless program scores exactly 100.
const (
	freshScopeWeight     = 35.0
	payoutWeight         = 20.0
	competitionWeight    = 20.0
	responsivenessWeight = 15.0
	accessShapeWeight    = 10.0

	maxHuntScore = 100.0
)

// Score bands and the value each one starts at.
const (
	bandPrime = "prime"
	bandGood  = "good"
	bandThin  = "thin"
	bandCold  = "cold"

	bandPrimeMin = 70
	bandGoodMin  = 45
	bandThinMin  = 20
)

// Submission states the access factor understands.
const (
	submissionStateOpen   = "open"
	submissionStatePaused = "paused"
	submissionStateClosed = "closed"
)

// Magnitudes shared by the factor curves.
const (
	// freshBountyBonusMax is the most the bounty eligible share of fresh scope
	// can add on top of the freshness curve: a fifth of the factor.
	freshBountyBonusMax = 0.20
	// competitionEfficiencyMax is the most response efficiency can add.
	competitionEfficiencyMax = 3.0
	// Neutral middles assumed when a responsiveness time is not published.
	neutralFirstResponseDays = 7.0
	neutralBountyTimeDays    = 30.0
	// Access shape splits evenly between an open scope and open submissions.
	accessScopePoints      = 5.0
	accessSubmissionPoints = 5.0
	// bountyTimeFloorShare applies once a bounty takes more than 90 days.
	bountyTimeFloorShare = 0.05
)

// scoreAnchor is one point on a piecewise linear score curve.
type scoreAnchor struct {
	x float64
	y float64
}

// relativeCurve maps a multiple of the platform median to a share of a factor's
// weight: half the median earns 40%, the median itself 70%, twice the median all
// of it. It saturates there because platform medians are noisy and a huge
// multiple is not meaningfully better than a solid one.
var relativeCurve = []scoreAnchor{
	{x: 0, y: 0},
	{x: 0.5, y: 0.40},
	{x: 1, y: 0.70},
	{x: 2, y: 1},
}

// absoluteFreshCurve grades fresh scope on raw counts, used when the platform
// median is unknown: 1 entry earns a quarter, 3 half, 7 three quarters, 14 all.
var absoluteFreshCurve = []scoreAnchor{
	{x: 0, y: 0},
	{x: 1, y: 0.25},
	{x: 3, y: 0.50},
	{x: 7, y: 0.75},
	{x: 14, y: 1},
}

// firstResponseCurve maps days to the first response share of the
// responsiveness factor. Past 14 days the curve's last anchor is the floor.
var firstResponseCurve = []scoreAnchor{
	{x: 1, y: 0.60},
	{x: 3, y: 0.40},
	{x: 7, y: 0.20},
	{x: 14, y: 0.05},
}

// bountyTimeCurve maps days to the bounty payment share of the responsiveness
// factor. bountyTimeShare applies the floor past 90 days, where the spec puts it.
var bountyTimeCurve = []scoreAnchor{
	{x: 7, y: 0.40},
	{x: 30, y: 0.25},
	{x: 90, y: 0.10},
}

// ComputeScore grades one program from 0 to 100. Every factor is capped at its
// weight and the total at 100. Unset inputs lower the score instead of being
// filled in with invented values, so an empty program scores low instead of
// looking average on every axis.
func ComputeScore(in ScoreInput) HuntScore {
	in = sanitizeScoreInput(in)
	factors := []ScoreFactor{
		freshScopeFactor(in),
		payoutFactor(in),
		competitionFactor(in),
		responsivenessFactor(in),
		accessShapeFactor(in),
	}
	value := int(math.Round(clampScore(SumPoints(factors), 0, maxHuntScore)))
	return HuntScore{Value: value, Band: ScoreBand(value), Factors: factors}
}

// ScoreBand maps a hunt score to its band label. Values outside 0..100 are
// clamped by the comparisons, so a caller always gets a known band.
func ScoreBand(value int) string {
	switch {
	case value >= bandPrimeMin:
		return bandPrime
	case value >= bandGoodMin:
		return bandGood
	case value >= bandThinMin:
		return bandThin
	default:
		return bandCold
	}
}

// SumPoints adds the earned points of every factor. It is the unrounded total
// the hunt score value is rounded from. A non-finite factor is skipped so one
// malformed entry cannot turn the total into NaN.
func SumPoints(factors []ScoreFactor) float64 {
	var total float64
	for _, f := range factors {
		if math.IsNaN(f.Points) || math.IsInf(f.Points, 0) {
			continue
		}
		total += f.Points
	}
	return total
}

// sanitizeScoreInput turns NaN, infinities and negatives into zero, which every
// field reads as "unknown". Doing it once up front means no factor has to
// defend against malformed input.
func sanitizeScoreInput(in ScoreInput) ScoreInput {
	in.FreshScope = scoreInt(in.FreshScope)
	in.FreshBountyScope = scoreInt(in.FreshBountyScope)
	in.TotalScope = scoreInt(in.TotalScope)
	in.AverageBounty = scoreFloat(in.AverageBounty)
	in.FirstResponseDays = scoreFloat(in.FirstResponseDays)
	in.BountyTimeDays = scoreFloat(in.BountyTimeDays)
	in.ResponseEfficiencyPct = clampScoreInt(in.ResponseEfficiencyPct, 0, 100)
	in.PlatformMedianFreshScope = scoreFloat(in.PlatformMedianFreshScope)
	in.PlatformMedianAvgBounty = scoreFloat(in.PlatformMedianAvgBounty)
	if in.FreshBountyScope > in.FreshScope {
		// The two counts come from different platform fields and can disagree;
		// bounty eligible entries can never outnumber the fresh scope itself.
		in.FreshBountyScope = in.FreshScope
	}
	return in
}

func scoreFloat(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}

func scoreInt(v int) int {
	if v < 0 {
		return 0
	}
	return v
}

func clampScore(v, lo, hi float64) float64 {
	if math.IsNaN(v) || v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampScoreInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// interpolateCurve reads the piecewise linear curve through anchors, clamping to
// the curve's ends outside the first and last anchor.
func interpolateCurve(x float64, anchors []scoreAnchor) float64 {
	if x <= anchors[0].x {
		return anchors[0].y
	}
	for i := 1; i < len(anchors); i++ {
		next := anchors[i]
		if x > next.x {
			continue
		}
		prev := anchors[i-1]
		if next.x == prev.x {
			return next.y
		}
		return prev.y + (next.y-prev.y)*(x-prev.x)/(next.x-prev.x)
	}
	return anchors[len(anchors)-1].y
}

func freshScopeFactor(in ScoreInput) ScoreFactor {
	f := ScoreFactor{Name: factorFreshScope, MaxPoints: freshScopeWeight}
	if in.FreshScope == 0 {
		f.Reason = "No new scope entries " + windowPhrase(in.WindowDays) + "."
		return f
	}
	points := freshScopeWeight * freshScopeShare(in)
	if in.FreshBountyScope > 0 {
		// New scope that can be paid for is worth more than new scope that cannot,
		// so the bounty eligible part tops the curve up by at most a fifth.
		share := float64(in.FreshBountyScope) / float64(in.FreshScope)
		points += freshScopeWeight * freshBountyBonusMax * clampScore(share, 0, 1)
	}
	f.Points = clampScore(points, 0, freshScopeWeight)
	f.Reason = freshScopeReason(in)
	return f
}

// freshScopeShare grades new scope against the platform median when one is
// known, and against absolute counts when it is not.
func freshScopeShare(in ScoreInput) float64 {
	fresh := float64(in.FreshScope)
	if in.PlatformMedianFreshScope > 0 {
		return interpolateCurve(fresh/in.PlatformMedianFreshScope, relativeCurve)
	}
	return interpolateCurve(fresh, absoluteFreshCurve)
}

func freshScopeReason(in ScoreInput) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d new %s %s", in.FreshScope, entryNoun(in.FreshScope), windowPhrase(in.WindowDays))
	if in.PlatformMedianFreshScope > 0 {
		ratio := float64(in.FreshScope) / in.PlatformMedianFreshScope
		fmt.Fprintf(&sb, ", %sx the platform median", formatAmount(ratio))
	} else {
		sb.WriteString(", platform median unknown")
	}
	if in.FreshBountyScope > 0 {
		fmt.Fprintf(&sb, ", %d of them bounty eligible", in.FreshBountyScope)
	}
	sb.WriteString(".")
	return sb.String()
}

// windowPhrase names the window a count was taken over, so a 30 day board never claims
// "this week".
func windowPhrase(days int) string {
	if days <= 0 || days == 7 {
		return "this week"
	}
	return fmt.Sprintf("in the last %d days", days)
}

func entryNoun(n int) string {
	if n == 1 {
		return "entry"
	}
	return "entries"
}

func payoutFactor(in ScoreInput) ScoreFactor {
	f := ScoreFactor{Name: factorPayout, MaxPoints: payoutWeight}
	if !in.OffersBounties {
		f.Reason = "The program does not pay bounties."
		return f
	}
	if in.AverageBounty == 0 {
		f.Reason = "The average bounty is not published, so payout earns nothing."
		return f
	}
	share := bountyAbsoluteShare(in.AverageBounty)
	if in.PlatformMedianAvgBounty > 0 {
		share = interpolateCurve(in.AverageBounty/in.PlatformMedianAvgBounty, relativeCurve)
	}
	f.Points = clampScore(payoutWeight*share, 0, payoutWeight)
	f.Reason = payoutReason(in)
	return f
}

// bountyAbsoluteShare grades the average bounty in US dollars when there is no
// platform median to compare against.
func bountyAbsoluteShare(avg float64) float64 {
	switch {
	case avg < 250:
		return 0.25
	case avg < 1000:
		return 0.50
	case avg < 3000:
		return 0.75
	default:
		return 1
	}
}

func payoutReason(in ScoreInput) string {
	amount := formatAmount(in.AverageBounty)
	if in.PlatformMedianAvgBounty > 0 {
		ratio := formatAmount(in.AverageBounty / in.PlatformMedianAvgBounty)
		return fmt.Sprintf("Average bounty of USD %s, %sx the platform median.", amount, ratio)
	}
	return fmt.Sprintf("Average bounty of USD %s, with no platform median to compare against.", amount)
}

// competitionTier is the parsed platform percentile, ordered from the most
// contested tier to the least contested one.
type competitionTier int

const (
	competitionUnknown competitionTier = iota
	competitionBottom50
	competitionTop50
	competitionTop25
	competitionTop10
	competitionTop5
	competitionTop1
)

func competitionFactor(in ScoreInput) ScoreFactor {
	f := ScoreFactor{Name: factorCompetition, MaxPoints: competitionWeight}
	tier := parseCompetitiveness(in.Competitiveness)
	points := competitionTierPoints(tier)
	if in.ResponseEfficiencyPct > 0 {
		// Response efficiency is the platform's only other hint at how much of a
		// queue actually gets answered, so it fills up to 3 spare points.
		room := competitionWeight - points
		if room > competitionEfficiencyMax {
			room = competitionEfficiencyMax
		}
		share := clampScore(float64(in.ResponseEfficiencyPct)/100, 0, 1)
		points += room * share
	}
	f.Points = clampScore(points, 0, competitionWeight)
	f.Reason = competitionReason(in, tier)
	return f
}

// parseCompetitiveness normalises the platform percentile enum. A missing or
// unrecognised value stays unknown instead of guessed at.
func parseCompetitiveness(raw string) competitionTier {
	normalised := strings.ToUpper(strings.TrimSpace(raw))
	normalised = strings.NewReplacer("-", "_", " ", "_", ".", "_").Replace(normalised)
	switch normalised {
	case "TOP_1_PERCENT":
		return competitionTop1
	case "TOP_5_PERCENT":
		return competitionTop5
	case "TOP_10_PERCENT":
		return competitionTop10
	case "TOP_25_PERCENT":
		return competitionTop25
	case "TOP_50_PERCENT":
		return competitionTop50
	case "BOTTOM_50_PERCENT":
		return competitionBottom50
	default:
		return competitionUnknown
	}
}

func competitionTierPoints(tier competitionTier) float64 {
	switch tier {
	case competitionTop1:
		return 20
	case competitionTop5:
		return 17
	case competitionTop10:
		return 14
	case competitionTop25:
		return 10
	case competitionTop50:
		return 6
	case competitionBottom50:
		return 2
	default:
		// Not knowing the field is better than being in the most contested half.
		return 8
	}
}

func competitionTierMeaning(tier competitionTier) string {
	switch tier {
	case competitionTop1:
		return "Competition sits in the top 1% least contested programs on the platform"
	case competitionTop5:
		return "Competition sits in the top 5% least contested programs on the platform"
	case competitionTop10:
		return "Competition sits in the top 10% least contested programs on the platform"
	case competitionTop25:
		return "Competition sits in the top 25% least contested programs on the platform"
	case competitionTop50:
		return "Competition sits in the top 50% least contested programs on the platform"
	case competitionBottom50:
		return "Competition sits in the bottom 50%, the most contested half of the platform"
	default:
		return "The platform does not report competition, so a neutral score is used"
	}
}

func competitionReason(in ScoreInput, tier competitionTier) string {
	reason := competitionTierMeaning(tier)
	if in.ResponseEfficiencyPct > 0 {
		reason = fmt.Sprintf("%s, with response efficiency at %d%%", reason, in.ResponseEfficiencyPct)
	}
	return reason + "."
}

func responsivenessFactor(in ScoreInput) ScoreFactor {
	f := ScoreFactor{Name: factorResponsiveness, MaxPoints: responsivenessWeight}
	firstDays := in.FirstResponseDays
	bountyDays := in.BountyTimeDays
	firstKnown := firstDays > 0
	bountyKnown := bountyDays > 0
	// Unknown times get the neutral middle of their band, so a program with no
	// published stats lands between a fast one and a slow one.
	if !firstKnown {
		firstDays = neutralFirstResponseDays
	}
	if !bountyKnown {
		bountyDays = neutralBountyTimeDays
	}
	share := firstResponseShare(firstDays) + bountyTimeShare(bountyDays)
	f.Points = clampScore(responsivenessWeight*share, 0, responsivenessWeight)
	f.Reason = responsivenessReason(firstDays, bountyDays, firstKnown, bountyKnown)
	return f
}

// firstResponseShare is the first response part of the responsiveness factor:
// a day or less earns 60% of the factor, three days 40%, a week 20%, and two
// weeks or more the 5% floor.
func firstResponseShare(days float64) float64 {
	return interpolateCurve(days, firstResponseCurve)
}

// bountyTimeShare is the bounty payment part of the responsiveness factor: a
// week or less earns 40% of the factor, a month 25%, three months 10%, and
// anything slower the 5% floor.
func bountyTimeShare(days float64) float64 {
	if days > 90 {
		return bountyTimeFloorShare
	}
	return interpolateCurve(days, bountyTimeCurve)
}

func responsivenessReason(firstDays, bountyDays float64, firstKnown, bountyKnown bool) string {
	first := "First response in " + formatDays(firstDays)
	if !firstKnown {
		first = "First response not reported (" + formatDays(firstDays) + " assumed)"
	}
	bounty := "bounty in " + formatDays(bountyDays)
	if !bountyKnown {
		bounty = "bounty time not reported (" + formatDays(bountyDays) + " assumed)"
	}
	return first + ", " + bounty + "."
}

func formatDays(days float64) string {
	if days == 1 {
		return "1 day"
	}
	return formatAmount(days) + " days"
}

func accessShapeFactor(in ScoreInput) ScoreFactor {
	f := ScoreFactor{Name: factorAccessShape, MaxPoints: accessShapeWeight}
	state := normaliseSubmissionState(in.SubmissionState)
	points := 0.0
	if in.OpenScope {
		points += accessScopePoints
	}
	if state == submissionStateOpen || state == submissionStatePaused {
		// A pause keeps the submission points so a program's score does not swing
		// while it is temporarily closed; the reason carries the warning instead.
		points += accessSubmissionPoints
	}
	f.Points = clampScore(points, 0, accessShapeWeight)
	f.Reason = accessShapeReason(in, state)
	return f
}

func normaliseSubmissionState(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

func accessShapeReason(in ScoreInput, state string) string {
	var sb strings.Builder
	if in.OpenScope {
		sb.WriteString("Scope is open")
	} else {
		sb.WriteString("Scope is not open")
	}
	if in.TotalScope > 0 {
		fmt.Fprintf(&sb, " (%d active entries)", in.TotalScope)
	}
	switch state {
	case submissionStateOpen:
		sb.WriteString(", submissions are open.")
	case submissionStatePaused:
		sb.WriteString(", submissions are paused, points kept so the score stays comparable.")
	case submissionStateClosed:
		sb.WriteString(", submissions are closed.")
	default:
		sb.WriteString(", submission state is not reported.")
	}
	return sb.String()
}
