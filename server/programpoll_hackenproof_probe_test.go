package server

import (
	"os"
	"testing"
)

// Probes the programs whose payload carries no activity name, to confirm the
// status + end-date fallback still yields a submission state.
func TestLiveProbeHackenProofStatusFallback(t *testing.T) {
	if os.Getenv("OBSIDRA_HACKENPROOF_PROBE") == "" {
		t.Skip("set OBSIDRA_HACKENPROOF_PROBE=1")
	}
	source := &hackenProofSource{}
	for _, handle := range []string{"allbridge", "bitmart-exchange", "calyx-smart-contract", "lachain-dot-io", "1inch-aqua"} {
		page, err := source.fetchPagePayload(t.Context(), handle)
		if err != nil {
			t.Logf("%-24s ERR %v", handle, err)
			continue
		}
		state := hackenProofSubmissionState(page.Status, page.Activity, hackenProofParseDate(page.EndDate))
		t.Logf("%-24s status=%-7s activity=%-10s end=%s -> submission=%s",
			handle, page.Status, page.Activity, page.EndDate, state)
		if state == "" {
			t.Errorf("%s: no submission state derived", handle)
		}
	}
}
