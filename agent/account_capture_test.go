package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestAuthorizationMetadataNamesCredentialReveal: the approval card and the
// auto-approve gate must be able to tell a plain get from a password reveal.
func TestAuthorizationMetadataNamesCredentialReveal(t *testing.T) {
	raw := accountToolAuthorizationMetadata(accountToolInput{Action: "get", ID: "acct-1", Reveal: true})
	if !strings.Contains(string(raw), `"reveal":true`) {
		t.Fatalf("metadata does not carry reveal: %s", raw)
	}
	plain := accountToolAuthorizationMetadata(accountToolInput{Action: "get", ID: "acct-1"})
	var decoded map[string]any
	if err := json.Unmarshal(plain, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, present := decoded["reveal"]; present {
		t.Fatalf("plain get metadata must not claim a reveal: %s", plain)
	}
}
