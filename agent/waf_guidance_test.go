package agent

import (
	"strings"
	"testing"
)

// TestWAFGuidanceCarriesTheMeasuredRules: scanner-default fingerprints were rejected
// 100% of the time on the live target; the guidance must say so and forbid treating a
// rejection as a dead surface.
func TestWAFGuidanceCarriesTheMeasuredRules(t *testing.T) {
	for _, want := range []string{"100%", "browser-shaped User-Agent", "Request Rejected", "probe_gateway", "Never mark a surface dead"} {
		if !strings.Contains(wafFingerprintGuidance, want) {
			t.Fatalf("waf guidance lacks %q", want)
		}
	}
}
