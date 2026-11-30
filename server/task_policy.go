package server

import (
	"log"
	"os"
	"regexp"
	"strings"

	pgdb "obsidra/db"
)

// uaSuffixRegex finds the token a program requires appended to the User-Agent, e.g.
// "Append the string `(h1)` to your user-agent" or "User-Agent: [..] (h1)".
var uaSuffixRegex = regexp.MustCompile(`\(([A-Za-z0-9_-]{1,16})\)`)

// parseRequiredUASuffix extracts the program-required User-Agent suffix from a task
// description. Empty means the program states no suffix rule.
func parseRequiredUASuffix(description string) string {
	lines := strings.Split(description, "\n")
	for _, line := range lines {
		low := strings.ToLower(line)
		if !strings.Contains(low, "user-agent") && !strings.Contains(low, "user agent") {
			continue
		}
		if m := uaSuffixRegex.FindStringSubmatch(line); len(m) > 1 {
			return "(" + m[1] + ")"
		}
	}
	// The rule sometimes spans lines (heading "Header:" then the append instruction).
	if idx := strings.Index(strings.ToLower(description), "append the string"); idx >= 0 {
		window := description[idx:]
		if end := strings.IndexByte(window, '\n'); end > 0 {
			window = window[:end]
		}
		if m := uaSuffixRegex.FindStringSubmatch(window); len(m) > 1 {
			return "(" + m[1] + ")"
		}
	}
	return ""
}

// policyConstraint is one program-rule-derived operation constraint.
type policyConstraint struct {
	Kind string
	Text string
}

var policyConstraintRules = []struct {
	re   *regexp.Regexp
	text string
}{
	{regexp.MustCompile(`(?i)denial[- ]of[- ]service|\bstress test|\bdos\b`),
		"Denial-of-service, stress, or availability testing is prohibited by the program policy."},
	{regexp.MustCompile(`(?i)brute[- ]?forc|credential[- ]?stuff`),
		"Brute-force or credential-stuffing activity is prohibited by the program policy."},
	{regexp.MustCompile(`(?i)social engineer`),
		"Social engineering of staff or users is prohibited by the program policy."},
	{regexp.MustCompile(`(?i)physical (?:access|testing|security)`),
		"Physical testing or access is prohibited by the program policy."},
	{regexp.MustCompile(`(?i)\b(?:malware|ransomware|backdoor)\b`),
		"Malware, ransomware, or backdoor deployment is prohibited by the program policy."},
	{regexp.MustCompile(`(?i)\b(?:spam\w*|phishing)\b`),
		"Spam or phishing activity is prohibited by the program policy."},
	{regexp.MustCompile(`(?i)(?:medical|clinical) (?:professional|staff|provider)`),
		"Interaction with clinicians, medical staff, or real patients is prohibited by the program policy."},
}

// policyProhibitionCue marks a sentence as a program rule, so "(h1) in the UA" or scope
// prose never turns into an operation constraint.
var policyProhibitionCue = regexp.MustCompile(`(?i)\b(?:do not|don't|must not|may not|prohibited|forbidden|not allowed|cannot)\b`)

// parsePolicyConstraints extracts the operation constraints a bug-bounty policy states in
// the task description (no DoS/brute force/social engineering/physical/…). These become
// task_constraints so planner and worker prompts frame the exploration boundary instead of
// agents discovering the rules mid-run.
func parsePolicyConstraints(description string) []policyConstraint {
	sentences := policySentenceSplit.Split(description, -1)
	seen := map[string]bool{}
	out := make([]policyConstraint, 0, 4)
	for _, sentence := range sentences {
		if !policyProhibitionCue.MatchString(sentence) {
			continue
		}
		for _, rule := range policyConstraintRules {
			if seen[rule.text] || !rule.re.MatchString(sentence) {
				continue
			}
			seen[rule.text] = true
			out = append(out, policyConstraint{Kind: "deny", Text: rule.text})
		}
	}
	out = append(out, parseOutOfScopeClasses(description, seen)...)
	return out
}

var outOfScopeHeading = regexp.MustCompile(`(?i)^#+\s*out[ -]?of[ -]?scope`)
var policyBullet = regexp.MustCompile(`^\s*[-*+]\s+(.+)$`)

// parseOutOfScopeClasses turns the program's explicit out-of-scope class list into deny
// constraints, so agents stop treating e.g. APK-manifest findings as reportable.
func parseOutOfScopeClasses(description string, seen map[string]bool) []policyConstraint {
	var out []policyConstraint
	inSection := false
	for _, line := range strings.Split(description, "\n") {
		if outOfScopeHeading.MatchString(strings.TrimSpace(line)) {
			inSection = true
			continue
		}
		if !inSection {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") || outOfScopeHeading.MatchString(trimmed) {
			break // next section
		}
		m := policyBullet.FindStringSubmatch(line)
		if len(m) < 2 {
			continue
		}
		text := strings.TrimSpace(m[1])
		if len(text) > 220 {
			text = text[:220] + "…"
		}
		label := "Out of scope by program policy: " + text
		if seen[label] {
			continue
		}
		seen[label] = true
		out = append(out, policyConstraint{Kind: "deny", Text: label})
		if len(out) >= 15 {
			break
		}
	}
	return out
}

var policySentenceSplit = regexp.MustCompile(`[.!?\n]+`)

// seedPolicyConstraints persists the description's program rules for a task at launch.
func (s *Server) seedPolicyConstraints(t *Task) { seedPolicyConstraintsForTask(t) }

// seedPolicyConstraintsForTask is the shared, idempotent backfill used both at task
// launch and when an existing task is reloaded after a restart, so rules stated only in
// the description reach running hunts too.
func seedPolicyConstraintsForTask(t *Task) {
	if t == nil || t.Store == nil {
		return
	}
	parsed := parsePolicyConstraints(t.Description)
	if len(parsed) == 0 {
		return
	}
	existing, err := t.Store.ListConstraints()
	if err != nil {
		log.Printf("[policy] task %s: list constraints: %v", t.ID, err)
		return
	}
	have := make(map[string]bool, len(existing))
	for _, c := range existing {
		have[c.Text] = true
	}
	added := 0
	for _, pc := range parsed {
		if have[pc.Text] {
			continue
		}
		if _, err := t.Store.AddConstraint(pc.Kind, pc.Text, "system"); err != nil {
			log.Printf("[policy] task %s: add constraint: %v", t.ID, err)
			continue
		}
		added++
	}
	if added > 0 {
		log.Printf("[policy] task %s: added %d program-policy constraint(s) from the description", t.ID, added)
	}
}

// uaPolicy is the parsed program User-Agent rule. Literal is a fixed token from the
// description (K Health "(h1)"); UsernamePlaceholder means the policy asks for the
// researcher's HackerOne username instead.
type uaPolicy struct {
	Literal             string
	UsernamePlaceholder bool
}

var uaUsernamePlaceholderRe = regexp.MustCompile(`(?i)[\(\[\{<]\s*(?:your[ _-]?)?(?:hackerone[ _-]?)?(?:user[ _-]?name|handle|researcher|your[ _-]?name)\s*[\)\]\}>]`)

// parseUAPolicy distinguishes a literal suffix from a username placeholder. A policy
// that says "append your HackerOne username" must never be satisfied with the literal
// text "(username)".
func parseUAPolicy(description string) uaPolicy {
	lines := strings.Split(description, "\n")
	for _, line := range lines {
		low := strings.ToLower(line)
		if !strings.Contains(low, "user-agent") && !strings.Contains(low, "user agent") {
			continue
		}
		if uaUsernamePlaceholderRe.MatchString(line) || strings.Contains(low, "username") || strings.Contains(low, "user name") || strings.Contains(low, "your handle") {
			return uaPolicy{UsernamePlaceholder: true}
		}
		if m := uaSuffixRegex.FindStringSubmatch(line); len(m) > 1 {
			token := strings.ToLower(m[1])
			switch token {
			case "username", "yourusername", "your-username", "your_username", "h1username",
				"h1-username", "h1_username", "handle", "researcher", "name", "yourname":
				return uaPolicy{UsernamePlaceholder: true}
			}
			return uaPolicy{Literal: "(" + m[1] + ")"}
		}
	}
	// Rule may span lines ("Append the string ..." then a User-Agent example).
	if idx := strings.Index(strings.ToLower(description), "append the string"); idx >= 0 {
		window := description[idx:]
		if end := strings.IndexByte(window, '\n'); end > 0 {
			window = window[:end]
		}
		if m := uaSuffixRegex.FindStringSubmatch(window); len(m) > 1 {
			return uaPolicy{Literal: "(" + m[1] + ")"}
		}
	}
	return uaPolicy{}
}

// hackeroneUsername returns the configured researcher username used to satisfy
// username-placeholder UA policies. Empty means unknown: callers must fail closed.
func hackeroneUsername(pg *pgdb.DB) string {
	if pg != nil {
		// Explicit override, then the HackerOne program identity the platform already
		// stores (programs.hackerone.username), then the derived researcher email alias
		// (bugdotexe@wearehackerone.com / bugdotexe+tag@...).
		for _, key := range []string{"hackerone_username", "programs.hackerone.username"} {
			if v, ok, _ := pg.GetSetting(key); ok {
				if u := sanitizeHackeroneUsername(v); u != "" {
					return u
				}
			}
		}
		if v, ok, _ := pg.GetSetting("test_email.researcher_alias"); ok {
			if u := usernameFromResearcherAlias(v); u != "" {
				return u
			}
		}
	}
	if u := sanitizeHackeroneUsername(os.Getenv("OBSIDRA_HACKERONE_USERNAME")); u != "" {
		return u
	}
	return ""
}

// usernameFromResearcherAlias extracts the HackerOne username from a researcher alias
// address: "bugdotexe+task123@wearehackerone.com" -> "bugdotexe".
func usernameFromResearcherAlias(alias string) string {
	local := strings.TrimSpace(alias)
	if at := strings.IndexByte(local, '@'); at >= 0 {
		local = local[:at]
	}
	if plus := strings.IndexByte(local, '+'); plus >= 0 {
		local = local[:plus]
	}
	return sanitizeHackeroneUsername(local)
}

func sanitizeHackeroneUsername(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "(")
	v = strings.TrimSuffix(v, ")")
	for _, r := range v {
		if !(r == '-' || r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return ""
		}
	}
	return v
}

// resolveTaskUASuffix resolves the policy to a wire-ready suffix. A username rule with
// no configured username resolves to "" (and logs), never to a placeholder literal.
func resolveTaskUASuffix(pg *pgdb.DB, description string) string {
	pol := parseUAPolicy(description)
	if pol.Literal != "" {
		return pol.Literal
	}
	if !pol.UsernamePlaceholder {
		return ""
	}
	user := hackeroneUsername(pg)
	if user == "" {
		log.Printf("[policy] User-Agent rule requires the HackerOne username but none is configured (set hackerone_username or OBSIDRA_HACKERONE_USERNAME); omitting the suffix rather than sending a placeholder")
		return ""
	}
	return "(" + user + ")"
}
