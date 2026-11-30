package server

import "testing"

// TestSMSMCPToolsAreDirectlyVisible: grizzly-sms is small and decision-critical for
// phone-gated signups, but as a deferred MCP its schema was withheld — workers only
// ever saw names and made zero calls. It must be directly visible; captcha/browser
// stay deferred.
func TestSMSMCPToolsAreDirectlyVisible(t *testing.T) {
	if mcpToolsDeferred("grizzly-sms") {
		t.Fatal("grizzly-sms tools must not be deferred")
	}
	for _, name := range []string{"2captcha", "browser", "HackenProof"} {
		if !mcpToolsDeferred(name) {
			t.Fatalf("%s should stay deferred", name)
		}
	}
}
