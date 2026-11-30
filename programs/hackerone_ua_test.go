package programs

import (
	"strings"
	"testing"

	"obsidra/requestpolicy"
)

// TestHackerOneUserAgentIsACommonBrowserIdentity: program sync is an outbound
// request to a third party (HackerOne), so it must look like an ordinary client.
// This is a private deployment: the header must not name the platform, its repo
// or the upstream project threat-intel feeds publish as an IOC.
func TestHackerOneUserAgentIsACommonBrowserIdentity(t *testing.T) {
	if hackerOneUserAgent != requestpolicy.DefaultAssessmentUserAgent {
		t.Fatalf("HackerOne User-Agent = %q, want the common browser identity %q",
			hackerOneUserAgent, requestpolicy.DefaultAssessmentUserAgent)
	}
	// A browser identity carries only the Mozilla/5.0 product grammar: any other
	// product name, repo URL or SDK string in there would be a fingerprint.
	for _, forbidden := range []string{"obsidra", "github.com", "the SDK", "+http", "sdk"} {
		if strings.Contains(strings.ToLower(hackerOneUserAgent), forbidden) {
			t.Fatalf("HackerOne User-Agent still names %q: %q", forbidden, hackerOneUserAgent)
		}
	}
}
