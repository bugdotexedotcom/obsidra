package requestpolicy

import (
	"net/http"
	"os"
	"strings"
)

const DefaultAssessmentUserAgent string = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"

func ResolveAssessmentUserAgent(explicit string) string {
	if explicit = strings.TrimSpace(explicit); explicit != "" {
		return explicit
	}
	if userAgent, ok := os.LookupEnv("OBSIDRA_HTTP_USER_AGENT"); ok {
		return userAgent
	}
	return DefaultAssessmentUserAgent
}

// goDefaultUserAgentPrefix is the identity net/http writes when the caller sets no
// User-Agent of its own.
const goDefaultUserAgentPrefix = "go-http-client/"

// toolUserAgentPrefixes are the default identities of the HTTP clients and automation
// libraries agents actually invoke (the runtime image ships curl, wget, ffuf, nuclei,
// katana, sqlmap, dalfox, httpx; worker scripts use python/requests and Go clients). A
// target-facing request carrying one of these advertises the tooling, so it is replaced
// by the assessment identity — an explicit browser identity or a deliberate custom UA
// is still preserved, because "the header exists" cannot tell a chosen identity from a
// client default for every library in the world.
var toolUserAgentPrefixes = []string{
	"curl/", "libcurl", "wget/", "python-requests/", "python-urllib/", "python-urllib3/",
	"aiohttp/", "httpx/", "requests/", "go-http-client/", "okhttp/", "java/",
	"httpclient/", "apache-httpclient", "libwww-perl/", "lwp-trivial/", "ruby", "php/",
	"axios/", "node-fetch/", "undici", "got/", "reqwest/", "hackney/", "faraday/",
	"mechanize/", "scrapy/", "colly/",
	"ffuf", "nuclei", "katana", "sqlmap", "dalfox", "gobuster", "dirb", "nikto",
	"masscan", "nmap", "zgrab", "amass", "subfinder", "httprobe", "whatweb", "wpscan",
	"joomscan", "arjun", "feroxbuster", "dirsearch", "gospider", "hakrawler", "xray",
	"wfuzz", "burp", "zap",
}

// IsToolUserAgent reports whether value is a known client/library default rather than a
// browser identity the operator or agent deliberately chose.
func IsToolUserAgent(value string) bool {
	lower := strings.ToLower(strings.TrimSpace(value))
	if lower == "" {
		return false // explicit blank is preserved: it hides the UA, it does not name a tool
	}
	for _, prefix := range toolUserAgentPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func ApplyAssessmentUserAgent(req *http.Request, explicit string) {
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	for name, values := range req.Header {
		if !strings.EqualFold(name, "User-Agent") {
			continue
		}
		if len(values) == 1 && IsToolUserAgent(values[0]) {
			// Tool default (curl/7.88.1, python-requests/…, ffuf, …): replace it. This is
			// the single egress point, so it also covers tools the image wrappers do not
			// know and absolute binaries that bypass them.
			req.Header.Set("User-Agent", ResolveAssessmentUserAgent(explicit))
			return
		}
		return
	}
	req.Header.Set("User-Agent", ResolveAssessmentUserAgent(explicit))
}
