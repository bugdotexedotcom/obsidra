package tool

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// TestWebFetchURLPolicyRefusesBeforeFetching: the host app installs an egress
// policy (obsidra/netguard) so an internal address is refused before a request is
// made, and the model gets a readable tool error.
func TestWebFetchURLPolicyRefusesBeforeFetching(t *testing.T) {
	called := false
	fetch := NewWebFetch(WebFetchConfig{URLPolicy: func(raw string) error {
		called = true
		if strings.Contains(raw, "169.254.169.254") {
			return errPolicyRefused
		}
		return nil
	}})
	res, err := fetch.Call(context.Background(), json.RawMessage(`{"url":"http://169.254.169.254/latest/meta-data/"}`), nil)
	if err != nil {
		t.Fatalf("transport error: %v", err)
	}
	if !called {
		t.Fatal("the policy was not consulted")
	}
	if !res.IsError {
		t.Fatalf("egress policy refusal was not an error result: %+v", res)
	}
	if !strings.Contains(res.Content[0].Text, "169.254.169.254") {
		t.Fatalf("refusal does not name the target: %s", res.Content[0].Text)
	}
}

type policyError struct{}

func (policyError) Error() string { return "refusing to reach 169.254.169.254: link-local address" }

var errPolicyRefused = policyError{}
