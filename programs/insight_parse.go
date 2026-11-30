package programs

import (
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits the validator enforces on model text, so one verbose reply cannot bloat a
// board row or the stored payload.
const (
	insightMaxItems     = 5
	insightMaxItemChars = 220
	insightMaxSummary   = 280

	// insightScanLimit bounds how much of a reply is searched for the JSON object,
	// and insightMaxCandidates how many opening braces are tried.
	insightScanLimit     = 64 << 10
	insightMaxCandidates = 64
)

// Priority ceilings a program's own state imposes. The prompt already says a program
// that is not open or pays nothing cannot be hunt_now; the validator holds the model to it.
const (
	insightNotOpenCeiling  = PriorityWorthALookMin - 1
	insightNoBountyCeiling = PriorityHuntNowMin - 1
)

// Rejections worth echoing to the model: each names what to fix.
var (
	errInsightEmptyReply     = errors.New("the reply was empty")
	errInsightNoObject       = errors.New("the reply contains no JSON object")
	errInsightObjectNoFields = errors.New("the JSON object has none of the expected fields (priority, verdict, summary, reasons, angles, risks, assets)")
	errInsightNoSummary      = errors.New("summary is missing or empty")
	errInsightNoPriority     = errors.New("priority is missing or not a number, and verdict is not one of hunt_now, worth_a_look, low, skip")
)

const (
	emDash        = '\u2014'
	enDash        = '\u2013'
	horizontalBar = '\u2015'
)

// rawInsight is the model's reply before validation. Every field stays raw so a value
// of the wrong type costs that one field, not the whole verdict.
type rawInsight struct {
	Priority json.RawMessage `json:"priority"`
	Verdict  json.RawMessage `json:"verdict"`
	Summary  json.RawMessage `json:"summary"`
	Reasons  json.RawMessage `json:"reasons"`
	Angles   json.RawMessage `json:"angles"`
	Risks    json.RawMessage `json:"risks"`
	Assets   json.RawMessage `json:"assets"`
}

func (r rawInsight) hasAnyField() bool {
	for _, f := range []json.RawMessage{r.Priority, r.Verdict, r.Summary, r.Reasons, r.Angles, r.Risks, r.Assets} {
		if len(f) > 0 {
			return true
		}
	}
	return false
}

// ParseInsight validates one model reply against the input it was given and returns
// the insight to store. It accepts a code fence or prose around the JSON object,
// clamps the priority, derives the verdict from it, trims every text, removes dashes
// the project style forbids, and drops any asset the model did not get from the facts.
// It fails when no usable object is present or the summary is empty; the caller can
// echo the error to the model for one more try.
func ParseInsight(raw string, in InsightInput) (Insight, error) {
	obj, err := findInsightObject(raw)
	if err != nil {
		return Insight{}, err
	}
	summary := tidyText(rawString(obj.Summary), insightMaxSummary)
	if summary == "" {
		return Insight{}, errInsightNoSummary
	}

	verdict := normalizeVerdict(rawString(obj.Verdict))
	priority, havePriority := rawPriority(obj.Priority)
	switch {
	case havePriority:
		priority = clampInt(priority, 0, PriorityMax)
	case verdict != "":
		priority = representativePriority(verdict)
	default:
		return Insight{}, errInsightNoPriority
	}
	priority = capPriority(priority, in)

	return Insight{
		ProgramID:  in.ProgramID,
		WindowDays: in.WindowDays,
		Priority:   priority,
		// The priority is what ranks the board, so the verdict follows it. A stated
		// verdict that disagrees (or is not a verdict at all) is replaced, never trusted.
		Verdict: VerdictForPriority(priority),
		Summary: summary,
		Reasons: rawTextList(obj.Reasons),
		Angles:  rawTextList(obj.Angles),
		Risks:   rawTextList(obj.Risks),
		Assets:  groundedAssets(obj.Assets, in.FreshAssets),
	}, nil
}

// capPriority keeps a priority within what the program's state can support.
func capPriority(priority int, in InsightInput) int {
	state := strings.ToLower(strings.TrimSpace(in.SubmissionState))
	if state != "" && state != "open" && priority > insightNotOpenCeiling {
		priority = insightNotOpenCeiling
	}
	if !in.OffersBounties && priority > insightNoBountyCeiling {
		priority = insightNoBountyCeiling
	}
	return priority
}

// representativePriority is the priority used when the model gave a verdict but no
// usable number: the middle of that verdict's band.
func representativePriority(verdict string) int {
	switch verdict {
	case VerdictHuntNow:
		return 90
	case VerdictWorthALook:
		return 65
	case VerdictLow:
		return 35
	default:
		return 10
	}
}

// findInsightObject locates the first JSON object in the reply that carries any of
// the expected fields. Text before and after it, and a markdown fence around it, are ignored.
func findInsightObject(reply string) (rawInsight, error) {
	text := strings.TrimSpace(reply)
	if text == "" {
		return rawInsight{}, errInsightEmptyReply
	}
	if len(text) > insightScanLimit {
		text = text[:insightScanLimit]
	}
	sawObject := false
	tried := 0
	for start := 0; start < len(text) && tried < insightMaxCandidates; start++ {
		if text[start] != '{' {
			continue
		}
		tried++
		end := matchingBrace(text, start)
		if end < 0 {
			continue
		}
		var obj rawInsight
		if err := json.Unmarshal([]byte(text[start:end+1]), &obj); err != nil {
			continue
		}
		sawObject = true
		if obj.hasAnyField() {
			return obj, nil
		}
	}
	if sawObject {
		return rawInsight{}, errInsightObjectNoFields
	}
	return rawInsight{}, errInsightNoObject
}

// matchingBrace returns the index of the brace closing the one at start, skipping
// braces inside JSON strings, or -1 when the object never closes.
func matchingBrace(s string, start int) int {
	depth := 0
	inString, escaped := false, false
	for i := start; i < len(s); i++ {
		c := s[i]
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func rawString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return s
}

// rawPriority reads a priority the model wrote as a number or as a numeric string.
func rawPriority(raw json.RawMessage) (int, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return 0, false
		}
		parsed, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(s), "%"), 64)
		if err != nil {
			return 0, false
		}
		f = parsed
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	// Far outside 0..100 is still just "very high" or "very low"; bound it before the
	// integer conversion so the clamp sees a sane number.
	return int(math.Round(math.Max(-1000, math.Min(1000, f)))), true
}

// normalizeVerdict maps the model's wording to a verdict, or "" when it is none of them.
func normalizeVerdict(s string) string {
	v := strings.ToLower(strings.TrimSpace(s))
	v = strings.NewReplacer(" ", "_", "-", "_").Replace(v)
	if IsVerdict(v) {
		return v
	}
	return ""
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// rawTextList reads a list of strings, accepting a lone string as a list of one. Items
// are tidied, empty and repeated ones dropped, and the list capped.
func rawTextList(raw json.RawMessage) []string {
	out := []string{}
	if len(raw) == 0 {
		return out
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		items = []json.RawMessage{raw}
	}
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		text := tidyText(rawString(item), insightMaxItemChars)
		key := strings.ToLower(text)
		if text == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, text)
		if len(out) == insightMaxItems {
			break
		}
	}
	return out
}

// groundedAssets keeps only the model's asset notes whose identifier is one of the
// fresh assets it was shown, once each, with the identifier written as it is stored.
// Higher interest comes first; entries with an unknown interest level are dropped
// because the board cannot show them.
func groundedAssets(raw json.RawMessage, fresh []InsightFreshAsset) []InsightAsset {
	out := []InsightAsset{}
	if len(raw) == 0 || len(fresh) == 0 {
		return out
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return out
	}
	known := make([]string, 0, len(fresh))
	for _, a := range fresh {
		known = append(known, a.Identifier)
	}
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		var entry struct {
			Identifier string `json:"identifier"`
			Interest   string `json:"interest"`
			Note       string `json:"note"`
		}
		if err := json.Unmarshal(item, &entry); err != nil {
			continue
		}
		identifier, ok := matchIdentifier(entry.Identifier, known)
		interest := strings.ToLower(strings.TrimSpace(entry.Interest))
		if !ok || seen[identifier] || !IsInterest(interest) {
			continue
		}
		seen[identifier] = true
		out = append(out, InsightAsset{
			Identifier: identifier,
			Interest:   interest,
			Note:       tidyText(entry.Note, insightMaxItemChars),
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return interestRank(out[i].Interest) < interestRank(out[j].Interest) })
	if len(out) > insightMaxItems {
		out = out[:insightMaxItems]
	}
	return out
}

func interestRank(interest string) int {
	switch interest {
	case InterestHigh:
		return 0
	case InterestMedium:
		return 1
	default:
		return 2
	}
}

// matchIdentifier finds the stored identifier a model-written one refers to: an exact
// match first, then ignoring case and any quotes or backticks the model wrapped it in.
func matchIdentifier(candidate string, known []string) (string, bool) {
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return "", false
	}
	for _, k := range known {
		if k == candidate {
			return k, true
		}
	}
	trimmed := strings.TrimSpace(strings.Trim(candidate, "`'\""))
	for _, k := range known {
		if strings.EqualFold(k, trimmed) {
			return k, true
		}
	}
	return "", false
}

// tidyText flattens whitespace, removes the dashes the project style forbids, and cuts
// the text to at most max characters.
func tidyText(s string, max int) string {
	s = collapseSpaces(s)
	s = ScrubDashes(s)
	return truncateText(strings.TrimSpace(s), max)
}

// minSentenceKeep is the share of the allowed length a sentence-boundary cut must keep.
// Cutting back to a few words to avoid an ellipsis would throw away the substance.
const minSentenceKeep = 0.4

// truncateText cuts s to at most max characters. It prefers to end on a finished sentence,
// then on a whole word followed by "...", so a card never ends in the middle of a thought
// or a word.
func truncateText(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	window, _ := cutRunes(s, max)
	if end := lastSentenceEnd(window); end > 0 && float64(utf8.RuneCountInString(window[:end])) >= minSentenceKeep*float64(max) {
		return strings.TrimSpace(window[:end])
	}
	cut, _ := cutRunes(s, max-3)
	// Drop the partial word the cut landed in, unless the text has no space to cut at.
	if next := []rune(s)[utf8.RuneCountInString(cut)]; next != ' ' {
		if i := strings.LastIndexByte(cut, ' '); i > 0 {
			cut = cut[:i]
		}
	}
	return strings.TrimRight(cut, " ,;:") + "..."
}

// lastSentenceEnd returns the byte offset just past the last ". ", "! " or "? " inside
// text, or the length of text when it ends exactly on a terminator. 0 means none.
func lastSentenceEnd(text string) int {
	best := 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '.', '!', '?':
			if i+1 == len(text) || text[i+1] == ' ' {
				best = i + 1
			}
		}
	}
	return best
}

// ScrubDashes replaces em and en dashes with what the project style allows. An en dash
// inside a numeric range or a tight compound becomes a hyphen; every other dash becomes
// a comma break, or disappears when it has nothing to separate.
func ScrubDashes(s string) string {
	if !strings.ContainsFunc(s, isDashRune) {
		return s
	}
	runes := []rune(s)
	out := make([]rune, 0, len(runes))
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if !isDashRune(r) {
			out = append(out, r)
			continue
		}
		next := i + 1
		for next < len(runes) && unicode.IsSpace(runes[next]) {
			next++
		}
		prevRune, hasPrev := lastNonSpace(out)
		hasNext := next < len(runes)
		bothDigits := hasPrev && hasNext && unicode.IsDigit(prevRune) && unicode.IsDigit(runes[next])
		tight := i > 0 && !unicode.IsSpace(runes[i-1]) && i+1 < len(runes) && !unicode.IsSpace(runes[i+1])
		if r == enDash && (bothDigits || tight) {
			out = trimTrailingSpaces(out)
			out = append(out, '-')
			i = next - 1
			continue
		}
		out = trimTrailingSpaces(out)
		switch {
		case !hasPrev || !hasNext:
			// A dash at either end has nothing to separate.
		case isBreakPunct(prevRune):
			out = append(out, ' ')
		case isBreakPunct(runes[next]):
			// The following punctuation already marks the break.
		default:
			out = append(out, ',', ' ')
		}
		i = next - 1
	}
	return strings.TrimSpace(string(out))
}

func isDashRune(r rune) bool { return r == emDash || r == enDash || r == horizontalBar }

func isBreakPunct(r rune) bool { return strings.ContainsRune(",;:.!?", r) }

func lastNonSpace(runes []rune) (rune, bool) {
	for i := len(runes) - 1; i >= 0; i-- {
		if !unicode.IsSpace(runes[i]) {
			return runes[i], true
		}
	}
	return 0, false
}

func trimTrailingSpaces(runes []rune) []rune {
	for len(runes) > 0 && unicode.IsSpace(runes[len(runes)-1]) {
		runes = runes[:len(runes)-1]
	}
	return runes
}
