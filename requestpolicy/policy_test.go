package requestpolicy

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

const chromeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"

func TestResolveAssessmentUserAgentDefault(t *testing.T) {
	t.Setenv("OBSIDRA_HTTP_USER_AGENT", "")
	if err := os.Unsetenv("OBSIDRA_HTTP_USER_AGENT"); err != nil {
		t.Fatalf("unset OBSIDRA_HTTP_USER_AGENT: %v", err)
	}

	if got := ResolveAssessmentUserAgent(""); got != chromeUserAgent {
		t.Fatalf("ResolveAssessmentUserAgent() = %q, want %q", got, chromeUserAgent)
	}
	if DefaultAssessmentUserAgent != chromeUserAgent {
		t.Fatalf("DefaultAssessmentUserAgent = %q, want %q", DefaultAssessmentUserAgent, chromeUserAgent)
	}
}

func TestResolveAssessmentUserAgentExplicitOverride(t *testing.T) {
	t.Setenv("OBSIDRA_HTTP_USER_AGENT", "environment-agent")

	if got := ResolveAssessmentUserAgent("  explicit-agent  "); got != "explicit-agent" {
		t.Fatalf("ResolveAssessmentUserAgent() = %q, want %q", got, "explicit-agent")
	}
}

func TestResolveAssessmentUserAgentEnvironmentOverride(t *testing.T) {
	t.Setenv("OBSIDRA_HTTP_USER_AGENT", "environment-agent")

	if got := ResolveAssessmentUserAgent(" \t "); got != "environment-agent" {
		t.Fatalf("ResolveAssessmentUserAgent() = %q, want %q", got, "environment-agent")
	}
}

func TestResolveAssessmentUserAgentSetBlankEnvironment(t *testing.T) {
	t.Setenv("OBSIDRA_HTTP_USER_AGENT", "")

	if got := ResolveAssessmentUserAgent(""); got != "" {
		t.Fatalf("ResolveAssessmentUserAgent() = %q, want explicitly blank environment value", got)
	}
}

func TestApplyAssessmentUserAgentToAbsentHeader(t *testing.T) {
	t.Setenv("OBSIDRA_HTTP_USER_AGENT", "environment-agent")
	req := &http.Request{Header: make(http.Header)}

	ApplyAssessmentUserAgent(req, " explicit-agent ")

	if got := req.Header.Values("User-Agent"); len(got) != 1 || got[0] != "explicit-agent" {
		t.Fatalf("User-Agent values = %q, want exactly [explicit-agent]", got)
	}
}

func TestApplyAssessmentUserAgentPreservesExistingHeaders(t *testing.T) {
	tests := []struct {
		name   string
		header http.Header
		key    string
		want   []string
	}{
		{
			name:   "custom value",
			header: http.Header{"User-Agent": []string{"custom-agent"}},
			key:    "User-Agent",
			want:   []string{"custom-agent"},
		},
		{
			name:   "deliberately blank value",
			header: http.Header{"User-Agent": []string{""}},
			key:    "User-Agent",
			want:   []string{""},
		},
		{
			name:   "lowercase custom value",
			header: http.Header{"user-agent": []string{"differential-agent"}},
			key:    "user-agent",
			want:   []string{"differential-agent"},
		},
		{
			name:   "lowercase blank value",
			header: http.Header{"user-agent": []string{""}},
			key:    "user-agent",
			want:   []string{""},
		},
		{
			name:   "tool default is replaced",
			header: http.Header{"User-Agent": []string{"curl/8.4.0"}},
			key:    "User-Agent",
			// curl's default identifies the tooling, so it is replaced. Only a browser
			// identity or a deliberate non-tool value survives (see the cases above).
			want: []string{"replacement-agent"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := &http.Request{Header: tt.header.Clone()}

			ApplyAssessmentUserAgent(req, "replacement-agent")

			if got := req.Header[tt.key]; len(got) != len(tt.want) || (len(got) == 1 && got[0] != tt.want[0]) {
				t.Fatalf("%s values = %q, want %q", tt.key, got, tt.want)
			}
			if len(req.Header) != 1 {
				t.Fatalf("headers = %#v, want no duplicate User-Agent key", req.Header)
			}
		})
	}
}

// TestDefaultAssessmentUserAgentIsCommon: the shared outbound identity must be a
// normal browser UA, not a product string. Every outbound client that does not
// need a specific User-Agent uses this value.
func TestDefaultAssessmentUserAgentIsCommon(t *testing.T) {
	ua := DefaultAssessmentUserAgent
	if !strings.HasPrefix(ua, "Mozilla/5.0") {
		t.Fatalf("shared user agent is not browser-like: %q", ua)
	}
	// A browser identity carries only the Mozilla/5.0 product grammar: any other
	// product name, repo URL or SDK string in there would be a fingerprint.
	for _, forbidden := range []string{"obsidra", "github.com", "upstream-sdk", "+http", "sdk"} {
		if strings.Contains(strings.ToLower(ua), forbidden) {
			t.Fatalf("shared user agent names %q: %q", forbidden, ua)
		}
	}
}

// The MITM hook applies a UA only when the header is missing, but a Go client that sets
// no UA still sends Go-http-client/1.1 - the header exists without the caller having
// chosen it, and it reached the target. The review's own repro logged exactly that.
func TestApplyAssessmentUserAgentReplacesGoDefault(t *testing.T) {
	req := &http.Request{Header: http.Header{}}
	req.Header.Set("User-Agent", "Go-http-client/1.1")
	ApplyAssessmentUserAgent(req, "")
	if got := req.Header.Get("User-Agent"); strings.Contains(strings.ToLower(got), "go-http-client") {
		t.Fatalf("Go's default UA survived: %q", got)
	} else if got == "" {
		t.Fatal("no UA was set at all")
	}

	// A UA the caller chose is left alone.
	custom := &http.Request{Header: http.Header{}}
	custom.Header.Set("User-Agent", "Mozilla/5.0 (custom tool)")
	ApplyAssessmentUserAgent(custom, "")
	if got := custom.Header.Get("User-Agent"); got != "Mozilla/5.0 (custom tool)" {
		t.Fatalf("a caller-chosen UA was overwritten: %q", got)
	}
}

// TestApplyAssessmentUserAgentReplacesToolDefaults: every HTTP client shipped in the
// runtime image advertises itself by default; none of those identities may reach a
// target. A browser identity or a deliberate custom value is still preserved.
func TestApplyAssessmentUserAgentReplacesToolDefaults(t *testing.T) {
	replaced := []string{
		"curl/7.88.1",
		"Wget/1.21.3",
		"python-requests/2.31.0",
		"python-urllib3/2.0.7",
		"Python-urllib/3.12",
		"Go-http-client/1.1",
		"ffuf/2.1.0",
		"Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
		"katana/v1.1.0",
		"sqlmap/1.7#stable",
		"gobuster/3.6",
		"httpx/1.6.0",
		"dalfox/v3.0.0",
		"okhttp/4.12.0",
		"axios/1.6.0",
		"node-fetch/1.0",
	}
	for _, ua := range replaced {
		req := &http.Request{Header: http.Header{}}
		req.Header.Set("User-Agent", ua)
		ApplyAssessmentUserAgent(req, "replacement-agent")
		if got := req.Header.Get("User-Agent"); got != "replacement-agent" {
			t.Errorf("tool UA %q survived as %q", ua, got)
		}
	}
	preserved := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"my-program-required-agent/2.0",
	}
	for _, ua := range preserved {
		req := &http.Request{Header: http.Header{}}
		req.Header.Set("User-Agent", ua)
		ApplyAssessmentUserAgent(req, "replacement-agent")
		if got := req.Header.Get("User-Agent"); got != ua {
			t.Errorf("preserved UA %q became %q", ua, got)
		}
	}
}
