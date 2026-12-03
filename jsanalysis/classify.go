package jsanalysis

import (
	"net/url"
	"regexp"
	"strings"
)

// Bundle classification categories.
const (
	BundleFirstParty  = "first_party"
	BundleVendor      = "vendor"
	BundleWAFBot      = "waf_bot"
	BundleInlineState = "inline_state"
	BundleSourceMap   = "sourcemap"
)

// LibraryFingerprint identifies a third-party JavaScript library detected inside
// a bundle (useful for both vendor noise triage and known-CVE correlation).
type LibraryFingerprint struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// BundleClassification describes whether a captured JS body is first-party
// application code worth deep reverse engineering or third-party/WAF noise.
type BundleClassification struct {
	Kind       string               `json:"kind"`
	VendorName string               `json:"vendor_name,omitempty"`
	Confidence string               `json:"confidence"`
	Reason     string               `json:"reason,omitempty"`
	Libraries  []LibraryFingerprint `json:"libraries,omitempty"`
	Minified   bool                 `json:"minified"`
}

var (
	wafURLPatterns = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"imperva_incapsula", regexp.MustCompile(`(?i)_Incapsula_Resource|reese84|incap_ses`)},
		{"cloudflare_challenge", regexp.MustCompile(`(?i)/cdn-cgi/(?:challenge-platform|bm/cv|scripts/)`)},
		{"akamai_bot_manager", regexp.MustCompile(`(?i)/akam/\d+/|/_sec/|_abck|bm_sz`)},
		{"perimeterx", regexp.MustCompile(`(?i)/[a-z0-9]{4,10}/init\.js|px-cdn\.net|perimeterx`)},
		{"datadome", regexp.MustCompile(`(?i)js\.datadome\.co|datadome`)},
		{"kasada", regexp.MustCompile(`(?i)/149e9513-01fa-4fb0-aad4-566afd725d1b/|ips\.js`)},
		{"shape_f5", regexp.MustCompile(`(?i)/common\.js\?.*single|_imp_apg_r_`)},
	}

	wafBodyPatterns = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"imperva_incapsula", regexp.MustCompile(`(?i)reese84|_Incapsula_Resource|incapsula`)},
		{"akamai_bot_manager", regexp.MustCompile(`\bbmak\s*=|sensor_data|_abck|bm_telemetry`)},
		{"cloudflare_challenge", regexp.MustCompile(`_cf_chl_opt|__CF\$cv\$params`)},
		{"datadome", regexp.MustCompile(`ddjskey|datadome\.co`)},
		{"perimeterx", regexp.MustCompile(`_pxAppId|PX_CAPTCHA`)},
	}

	// Well-known vendor / analytics / widget file names & hosts.
	vendorURLPatterns = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"jquery", regexp.MustCompile(`(?i)(?:^|[/._-])jquery(?:[-.]?\d[\d.]*)?(?:\.min|\.slim)?\.js`)},
		{"react", regexp.MustCompile(`(?i)(?:^|[/._-])react(?:-dom)?(?:\.production|\.development)?(?:\.min)?\.js`)},
		{"angular", regexp.MustCompile(`(?i)(?:^|[/._-])angular(?:\.min)?\.js`)},
		{"vue", regexp.MustCompile(`(?i)(?:^|[/._-])vue(?:\.runtime)?(?:\.global)?(?:\.prod|\.min)?\.js`)},
		{"lodash", regexp.MustCompile(`(?i)(?:^|[/._-])lodash(?:\.min)?\.js`)},
		{"moment", regexp.MustCompile(`(?i)(?:^|[/._-])moment(?:-with-locales)?(?:\.min)?\.js`)},
		{"bootstrap", regexp.MustCompile(`(?i)(?:^|[/._-])bootstrap(?:\.bundle)?(?:\.min)?\.js`)},
		{"polyfill", regexp.MustCompile(`(?i)(?:^|[/._-])(?:polyfill|core-js|regenerator-runtime)[a-z0-9._-]*\.js`)},
		{"gtm_analytics", regexp.MustCompile(`(?i)(?:googletagmanager|google-analytics|gtag/js|analytics\.js|fbevents\.js|hotjar|segment\.com|mixpanel|amplitude|clarity\.ms|hubspot|hs-scripts|scriptloader/\d+\.js|optimizely|newrelic|nr-spa|datadog-rum|sentry|onetrust|cookielaw|cookiebot|intercom|zendesk|drift|livechat|recaptcha|hcaptcha|turnstile)`)},
		{"vendor_chunk", regexp.MustCompile(`(?i)(?:^|[/._-])(?:vendors?|framework|polyfills?|commons?)[.~-][a-f0-9]{6,}\.(?:chunk\.)?js$`)},
	}

	libraryBannerPatterns = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"jquery", regexp.MustCompile(`(?i)jQuery\s+(?:JavaScript\s+Library\s+)?v?(\d+\.\d+\.\d+(?:-[a-z0-9.]+)?)`)},
		{"react", regexp.MustCompile(`(?i)React\s+v?(\d+\.\d+\.\d+)`)},
		{"angular", regexp.MustCompile(`(?i)AngularJS\s+v?(\d+\.\d+\.\d+)`)},
		{"vue", regexp.MustCompile(`(?i)Vue\.js\s+v?(\d+\.\d+\.\d+)`)},
		{"lodash", regexp.MustCompile(`(?i)Lo-Dash\s+(\d+\.\d+\.\d+)|lodash\s+v?(\d+\.\d+\.\d+)`)},
		{"moment", regexp.MustCompile(`(?i)moment\.js\s+.*?version\s*:\s*(\d+\.\d+\.\d+)`)},
		{"axios", regexp.MustCompile(`(?i)axios\s+v?(\d+\.\d+\.\d+)`)},
		{"bootstrap", regexp.MustCompile(`(?i)Bootstrap\s+v?(\d+\.\d+\.\d+)`)},
		{"dompurify", regexp.MustCompile(`(?i)DOMPurify\s+v?(\d+\.\d+\.\d+)`)},
		{"handlebars", regexp.MustCompile(`(?i)handlebars\s+v?(\d+\.\d+\.\d+)`)},
		{"marked", regexp.MustCompile(`(?i)marked\s+v?(\d+\.\d+\.\d+)`)},
		{"swagger-ui", regexp.MustCompile(`(?i)swagger-ui\s+v?(\d+\.\d+\.\d+)`)},
		{"next.js", regexp.MustCompile(`"next"\s*:\s*"(\d+\.\d+\.\d+)"|next/dist/client`)},
	}

	// Heuristics for heavily obfuscated anti-bot scripts (e.g. Imperva Reese84 /
	// Shape / Akamai random-word URL paths like /yllace-to-they-All-of-your-Hoste-free-Our-Macd-w
	// carrying 250KB+ on 1-4 lines with VM base64 blobs or _0x hex-obfuscator tables).
	obfuscatedHexArrayPattern = regexp.MustCompile(`(?:\b[a-zA-Z0-9_$]*_0x[0-9a-f]{4,}|\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2}|window\.atob\(\s*["'][A-Za-z0-9+/=]{200,})`)
)

// ClassifyBundle determines whether a captured JS body is first-party app code,
// a third-party vendor/analytics library, a WAF/bot-defense script, inline SSR
// state, or a standalone source map.
func ClassifyBundle(rawURL string, body []byte) BundleClassification {
	minified := len(body) > 200 && !isAlreadyReadable(body)
	head := body
	if len(head) > 16<<10 {
		head = head[:16<<10]
	}

	// 0. Standalone JSON SourceMap v3 body.
	if looksLikeStandaloneSourceMap(body) {
		return BundleClassification{
			Kind:       BundleSourceMap,
			Confidence: "high",
			Reason:     "standalone SourceMap v3 JSON document",
			Minified:   minified,
		}
	}

	// 1. Inline SSR state blobs (e.g. #__NEXT_DATA__, #__NUXT__).
	if strings.Contains(rawURL, "#__NEXT_DATA__") || strings.Contains(rawURL, "#__NUXT__") ||
		strings.Contains(rawURL, "#__INITIAL_STATE__") {
		return BundleClassification{
			Kind:       BundleInlineState,
			Confidence: "high",
			Reason:     "serialized SSR initial state payload",
			Minified:   minified,
		}
	}

	// 2. WAF / anti-bot defense scripts (URL then body fingerprint).
	for _, p := range wafURLPatterns {
		if p.re.MatchString(rawURL) {
			return BundleClassification{
				Kind:       BundleWAFBot,
				VendorName: p.name,
				Confidence: "high",
				Reason:     "URL matches WAF/bot-defense pattern (" + p.name + ")",
				Minified:   minified,
			}
		}
	}
	for _, p := range wafBodyPatterns {
		if p.re.Match(head) {
			return BundleClassification{
				Kind:       BundleWAFBot,
				VendorName: p.name,
				Confidence: "high",
				Reason:     "body matches WAF/bot-defense signature (" + p.name + ")",
				Minified:   minified,
			}
		}
	}
	// Imperva / Shape / Akamai polymorphic random-word URL (>250KB on <=4 lines, no .js ext, heavy base64/hex obfuscation).
	if len(body) > 250<<10 && countLines(body) <= 4 && looksLikePolymorphicBotURL(rawURL) {
		tail := body
		if len(tail) > 16<<10 {
			tail = tail[len(tail)-16<<10:]
		}
		if obfuscatedHexArrayPattern.Match(head) || obfuscatedHexArrayPattern.Match(tail) {
			return BundleClassification{
				Kind:       BundleWAFBot,
				VendorName: "polymorphic_bot_defense",
				Confidence: "high",
				Reason:     "large single-line obfuscated anti-bot script on polymorphic non-.js path",
				Minified:   true,
			}
		}
	}

	// 3. Extract any library banners (kept even for first-party bundles).
	libs := detectLibraries(head)

	// 4. Third-party vendor / analytics / polyfill scripts.
	for _, p := range vendorURLPatterns {
		if p.re.MatchString(rawURL) {
			return BundleClassification{
				Kind:       BundleVendor,
				VendorName: p.name,
				Confidence: "high",
				Reason:     "URL matches vendor/analytics library (" + p.name + ")",
				Libraries:  libs,
				Minified:   minified,
			}
		}
	}
	// Pure single-library vendor file (e.g., jQuery served under custom path).
	if len(libs) == 1 && isStandaloneVendorBanner(head, libs[0].Name) {
		return BundleClassification{
			Kind:       BundleVendor,
			VendorName: libs[0].Name,
			Confidence: "medium",
			Reason:     "file header matches standalone vendor library (" + libs[0].Name + ")",
			Libraries:  libs,
			Minified:   minified,
		}
	}

	return BundleClassification{
		Kind:       BundleFirstParty,
		Confidence: "high",
		Reason:     "in-scope application JavaScript",
		Libraries:  libs,
		Minified:   minified,
	}
}

func detectLibraries(head []byte) []LibraryFingerprint {
	seen := map[string]bool{}
	var out []LibraryFingerprint
	for _, p := range libraryBannerPatterns {
		m := p.re.FindSubmatch(head)
		if m == nil {
			continue
		}
		ver := ""
		for i := 1; i < len(m); i++ {
			if len(m[i]) > 0 {
				ver = string(m[i])
				break
			}
		}
		key := p.name + "@" + ver
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, LibraryFingerprint{Name: p.name, Version: ver})
	}
	return out
}

func isStandaloneVendorBanner(head []byte, libName string) bool {
	prefix := head
	if len(prefix) > 512 {
		prefix = prefix[:512]
	}
	lower := strings.ToLower(string(prefix))
	switch libName {
	case "jquery", "lodash", "moment", "bootstrap", "angular", "vue", "dompurify", "handlebars":
		return strings.Contains(lower, libName) && (strings.Contains(lower, "license") || strings.Contains(lower, "copyright") || strings.Contains(lower, "/*!"))
	}
	return false
}

func looksLikePolymorphicBotURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	path := strings.Trim(u.Path, "/")
	if path == "" || strings.Contains(path, ".") || strings.Contains(path, "/") {
		return false
	}
	// Polymorphic Imperva/Shape paths have 5+ hyphen-separated pseudo-words and no extension.
	return strings.Count(path, "-") >= 5 && len(path) >= 30
}

// IsDeepReadWorthy reports whether a bundle classification should consume
// deep reverse-engineering budget.
func (c BundleClassification) IsDeepReadWorthy() bool {
	return c.Kind == BundleFirstParty || c.Kind == BundleInlineState || c.Kind == BundleSourceMap
}
