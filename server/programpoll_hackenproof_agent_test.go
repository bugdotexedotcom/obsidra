package server

import (
	"strings"
	"testing"

	"obsidra/requestpolicy"
)

// HackenProof serves its public pages through Cloudflare, which blackholes the
// TLS handshake for non-browser agents: an identifying bot UA makes the whole
// platform unreachable (observed as "TLS handshake timeout"). The poller must
// therefore present the same browser identity the console uses elsewhere.
func TestHackenProofPublicRequestsUseBrowserIdentity(t *testing.T) {
	if hackenProofUserAgent != requestpolicy.DefaultAssessmentUserAgent {
		t.Fatalf("hackenProofUserAgent = %q, want the shared browser identity %q",
			hackenProofUserAgent, requestpolicy.DefaultAssessmentUserAgent)
	}
	lowered := strings.ToLower(hackenProofUserAgent)
	for _, marker := range []string{"obsidra", "bot", "curl", "wget", "go-http"} {
		if strings.Contains(lowered, marker) {
			t.Errorf("hackenProofUserAgent advertises %q, which Cloudflare rejects", marker)
		}
	}
}
