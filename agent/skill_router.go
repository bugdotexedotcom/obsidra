package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"obsidra/db"
)

var (
	skillRootMu sync.RWMutex
	skillRoot   string
)

// SetSkillRoot configures the root directory containing Obsidra's offensive skills
// (each as <root>/<slug>/SKILL.md) so workers receive relevant skill playbooks
// automatically instead of relying on voluntary Skill tool calls.
func SetSkillRoot(dir string) {
	skillRootMu.Lock()
	skillRoot = strings.TrimSpace(dir)
	skillRootMu.Unlock()
}

func currentSkillRoot() string {
	skillRootMu.RLock()
	defer skillRootMu.RUnlock()
	return skillRoot
}

// classSkillMap maps normalized intent vulnerability classes to concrete skill slugs
// shipped under skills/. Ordered by highest bug-bounty signal first.
var classSkillMap = map[string][]string{
	"idor":                 {"bola-systematic-enumeration", "inconsistent-authentication"},
	"bfla":                 {"inconsistent-authentication", "bola-systematic-enumeration"},
	"auth-bypass":          {"broken-authentication", "inconsistent-authentication"},
	"oauth-oidc":           {"oauth-oidc-attacks", "account-linking-flows"},
	"account-takeover":     {"account-takeover", "account-linking-flows"},
	"jwt-weakness":         {"authentication-jwt", "broken-authentication"},
	"privilege-escalation": {"inconsistent-authentication", "bola-systematic-enumeration"},
	"race-condition":       {"race-conditions-methodology", "toctou-attacks"},
	"business-logic":       {"business-logic-mapper", "state-machine-traversal"},
	"mass-assignment":      {"mass-assignment", "bola-systematic-enumeration"},
	"request-smuggling":    {"http-request-smuggling", "http-desync-and-cache"},
	"cache-poisoning":      {"cache-poisoning", "web-cache-deception"},
	"graphql":              {"graphql-attacks", "graphql"},
	"cors":                 {"cors-misconfiguration"},
	"open-redirect":        {"open-redirect", "oauth-oidc-attacks"},
	"prototype-pollution":  {"prototype-pollution", "dom-clobbering"},
	"ssrf":                 {"ssrf", "oast-out-of-band"},
	"sqli":                 {"sql-injection"},
	"nosql":                {"nosql-injection"},
	"ssti":                 {"ssti"},
	"command-injection":    {"rce"},
	"deserialization":      {"insecure-deserialization"},
	"xxe":                  {"xxe"},
	"file-upload":          {"insecure-file-uploads", "upload-handler-enumeration"},
	"path-traversal":       {"path-traversal-lfi-rfi"},
	"xss":                  {"xss", "mutation-xss"},
	"websocket":            {"websocket-security"},
	"secret-exposure":      {"source-secret-detection"},
	"subdomain-takeover":   {"vercel", "aws-cloudfront"},
}

// signalSkillRules attaches tech/surface-specific skills when the intent summary
// mentions a concrete stack, protocol, or client artifact.
var signalSkillRules = []struct {
	keywords []string
	slug     string
}{
	{[]string{"graphql", "/graphql"}, "graphql-attacks"},
	{[]string{"grpc", "protobuf", "connect-protocol"}, "grpc"},
	{[]string{"oauth", "oidc", "redirect_uri", "pkce", "authorize", "workos"}, "oauth-oidc-attacks"},
	{[]string{"saml", "xml signature", "assertion"}, "saml-security"},
	{[]string{"electron", "appimage", "desktop app", "cursor", "grok build", "grok bot"}, "electron-desktop-security"},
	{[]string{"android", ".apk", "google play", "deep link"}, "android-pentesting"},
	{[]string{"ios", ".ipa", "apple store"}, "ios-testing"},
	{[]string{"cloudfront", "s3.amazonaws"}, "aws-cloudfront"},
	{[]string{"vercel"}, "vercel"},
	{[]string{"race", "concurrent", "toctou", "double spend", "coupon", "redeem", "transfer"}, "race-conditions-methodology"},
	{[]string{"cache", "cdn", "fastly", "akamai"}, "web-cache-deception"},
	{[]string{"websocket", "wss://", "ws://"}, "websocket-security"},
	{[]string{"scim", "/scim/"}, "scim-provisioning-security"},
	{[]string{"webhook", "callback"}, "webhook-callback-security"},
	{[]string{"waf", "cloudflare", "403 bypass", "castle", "turnstile"}, "waf-bypass-hunter"},
	{[]string{"chain", "escalat", "pivot"}, "hunting-decision-logic"},
}

// SelectSkillsForIntent chooses up to maxSkills (default 2) concrete skill slugs from
// the intent's normalized class and summary text cues.
func SelectSkillsForIntent(vulnClass, summary string, maxSkills int) []string {
	if maxSkills <= 0 {
		maxSkills = 2
	}
	seen := map[string]bool{}
	var out []string
	add := func(slug string) {
		if slug == "" || seen[slug] || len(out) >= maxSkills {
			return
		}
		seen[slug] = true
		out = append(out, slug)
	}

	norm := db.NormalizeIntentClass(vulnClass)
	if norm == "" {
		norm = strings.ToLower(strings.TrimSpace(vulnClass))
	}
	for _, slug := range classSkillMap[norm] {
		add(slug)
	}
	low := strings.ToLower(summary)
	for _, rule := range signalSkillRules {
		if len(out) >= maxSkills {
			break
		}
		for _, kw := range rule.keywords {
			if strings.Contains(low, kw) {
				add(rule.slug)
				break
			}
		}
	}
	return out
}

// loadSkillDigest reads <root>/<slug>/SKILL.md, strips YAML frontmatter, and clips to
// maxChars on a clean line boundary so auto-routed skills stay high-signal and bounded.
func loadSkillDigest(root, slug string, maxChars int) string {
	if root == "" || slug == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(root, slug, "SKILL.md"))
	if err != nil || len(raw) == 0 {
		return ""
	}
	text := strings.TrimSpace(string(raw))
	// Strip leading YAML frontmatter (`---\n...\n---`).
	if strings.HasPrefix(text, "---") {
		if end := strings.Index(text[3:], "\n---"); end >= 0 {
			text = strings.TrimSpace(text[3+end+4:])
		}
	}
	if text == "" {
		return ""
	}
	if maxChars > 0 && len(text) > maxChars {
		cut := text[:maxChars]
		if nl := strings.LastIndexByte(cut, '\n'); nl > maxChars/2 {
			cut = cut[:nl]
		}
		text = strings.TrimSpace(cut) + "\n[truncated: call Skill(\"" + slug + "\") for full playbook]"
	}
	return text
}

// routeWorkerSkillsBlock resolves the intent's class + text cues into auto-loaded
// tactical skill digests from Obsidra's local skill catalog, plus concise chaining
// discipline so workers systematically convert partial findings into Critical chains.
func routeWorkerSkillsBlock(intent *db.Node) string {
	if intent == nil {
		return ""
	}
	var payload struct {
		Summary string `json:"summary"`
		EV      struct {
			Class string `json:"class"`
		} `json:"ev"`
	}
	_ = json.Unmarshal(intent.Payload, &payload)
	slugs := SelectSkillsForIntent(payload.EV.Class, payload.Summary, 2)
	root := currentSkillRoot()

	var sb strings.Builder
	loaded := 0
	for _, slug := range slugs {
		digest := loadSkillDigest(root, slug, 1200)
		if digest == "" {
			continue
		}
		if loaded == 0 {
			sb.WriteString("\n\n=== AUTO-ROUTED OFFENSIVE PLAYBOOK (matched to this intent) ===")
		}
		sb.WriteString("\n\n[Skill: ")
		sb.WriteString(slug)
		sb.WriteString("]\n")
		sb.WriteString(digest)
		loaded++
	}
	if loaded > 0 {
		sb.WriteString("\n\nChaining & ledger discipline: whenever a test uncovers a reusable token/cookie, internal object ID, hidden route, or partial primitive (open redirect, CORS, info leak, weak role gate), immediately persist it via record_capability or propose_hypothesis so sibling workers can chain it into High/Critical impact.")
	}
	return sb.String()
}

// RecommendUntestedClasses inspects observed canonical routes for a task and returns
// modern high-EV bug-bounty classes that fit observed target signals yet have 0
// dispatched intents so far.
func RecommendUntestedClasses(routes []db.CanonicalRoute, dispatched map[string]int) []map[string]string {
	if len(routes) == 0 {
		return nil
	}
	hasOAuth := false
	hasGraphQL := false
	hasMutatingState := false
	hasJSONWrite := false
	hasUpload := false
	hasCDNOrProxy := false
	hasRedirectParam := false

	for _, r := range routes {
		p := strings.ToLower(r.PathTemplate)
		a := strings.ToLower(r.Authority)
		m := strings.ToUpper(r.Method)
		ct := strings.ToLower(r.ContentType)

		if strings.Contains(p, "oauth") || strings.Contains(p, "authorize") || strings.Contains(p, "callback") || strings.Contains(p, "sso") || strings.Contains(p, "oidc") || strings.Contains(a, "auth") {
			hasOAuth = true
		}
		if strings.Contains(p, "graphql") || strings.Contains(ct, "graphql") {
			hasGraphQL = true
		}
		if (m == "POST" || m == "PUT" || m == "PATCH") &&
			(strings.Contains(p, "transfer") || strings.Contains(p, "redeem") || strings.Contains(p, "coupon") ||
				strings.Contains(p, "billing") || strings.Contains(p, "credit") || strings.Contains(p, "checkout") ||
				strings.Contains(p, "invite") || strings.Contains(p, "enrol") || strings.Contains(p, "claim") || strings.Contains(p, "order")) {
			hasMutatingState = true
		}
		if (m == "PUT" || m == "PATCH" || m == "POST") &&
			(strings.Contains(p, "profile") || strings.Contains(p, "account") || strings.Contains(p, "user") ||
				strings.Contains(p, "member") || strings.Contains(p, "org") || strings.Contains(p, "team") || strings.Contains(p, "settings")) {
			hasJSONWrite = true
		}
		if strings.Contains(p, "upload") || strings.Contains(p, "import") || strings.Contains(p, "avatar") || strings.Contains(p, "attachment") || strings.Contains(ct, "multipart") {
			hasUpload = true
		}
		if strings.Contains(a, "cdn") || strings.Contains(a, "cloudfront") || strings.Contains(a, "vercel") || strings.Contains(a, "fastly") || strings.Contains(p, "/static") || strings.Contains(p, "/assets") {
			hasCDNOrProxy = true
		}
		if strings.Contains(p, "redirect") || strings.Contains(p, "return") || strings.Contains(p, "next") || strings.Contains(p, "login") {
			hasRedirectParam = true
		}
	}

	var recs []map[string]string
	add := func(class, reason string) {
		if dispatched[class] > 0 {
			return
		}
		recs = append(recs, map[string]string{"class": class, "reason": reason})
	}
	if hasOAuth {
		add("oauth-oidc", "OAuth/OIDC/SSO routes observed; test redirect_uri bypass, state/PKCE omission, audience/client confusion, and account-linking takeover.")
	}
	if hasMutatingState {
		add("race-condition", "State-mutating workflow routes observed (transfer/billing/coupon/invite/enrol/claim); test single-packet parallel TOCTOU double-spend or duplicate grant.")
	}
	if hasGraphQL {
		add("graphql", "GraphQL endpoint observed; test introspection/field suggestion, batching rate-limit bypass, and nested field-level authorization (BOLA/BFLA).")
	}
	if hasJSONWrite {
		add("mass-assignment", "Account/org/settings write endpoints observed; test injecting privileged JSON fields (role, is_admin, plan, org_id, verified, balance).")
	}
	if hasCDNOrProxy {
		add("cache-poisoning", "CDN/proxy-backed hosts observed; test unkeyed headers (X-Forwarded-Host, X-Original-URL) and web cache deception path delimiters (/me.css, /me;a.js).")
	}
	if hasUpload {
		add("file-upload", "Upload/import routes observed; test polyglot/SVG/HTML XSS, path traversal in filename, SSRF via remote import URL, and storage ACL bypass.")
	}
	if hasRedirectParam {
		add("open-redirect", "Login/redirect routes observed; test open redirect chaining with OAuth redirect_uri or token leakage via Referer.")
	}
	if len(routes) >= 10 {
		add("cors", "Multi-endpoint API surface observed; test reflected Origin/null/subdomain-prefix CORS with Access-Control-Allow-Credentials: true on authenticated JSON routes.")
		add("request-smuggling", "Multi-tier web surface observed; test HTTP/1.1 CL.TE/TE.CL and H2.CL desync or front-end/back-end path normalization mismatches (..;/, %2f).")
	}
	return recs
}
