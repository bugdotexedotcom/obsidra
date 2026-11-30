package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"obsidra-sdk/llm"
)

// Review finding p1-accounts-01: a `reveal` result reached the durable transcript
// verbatim - password, provider token, OTP, verification link - and the transcript
// outlives the task that revealed it (it is exported with archives and read back by
// later agents). The path guard stops a cross-task READ; this stops the secret being
// stored at all.
func TestAccountTranscriptRedactorWithholdsRevealedCredentials(t *testing.T) {
	const password = "unit-test-password-7d557f70"
	const token = "unit-test-provider-token-0d493313"

	redactor := NewAccountTranscriptRedactor()

	// 1. The call. Its input carries a credential for `import`.
	call := &llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{
		Type:  llm.BlockToolUse,
		ID:    "call-1",
		Name:  accountToolName,
		Input: json.RawMessage(`{"action":"import","id":"acct-1","password":"` + password + `","provider_token":"` + token + `"}`),
	}}}
	redactor.Redact(call)
	encodedInput := string(call.Content[0].Input)
	if strings.Contains(encodedInput, password) || strings.Contains(encodedInput, token) {
		t.Fatalf("the invocation input kept a credential: %s", encodedInput)
	}
	// The audit fields survive, so a human can still see what was called.
	if !strings.Contains(encodedInput, `"action":"import"`) || !strings.Contains(encodedInput, `"id":"acct-1"`) {
		t.Fatalf("the redacted input lost its audit fields: %s", encodedInput)
	}

	// 2. The result, in a later message.
	result := &llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{{
		Type:      llm.BlockToolResult,
		ToolUseID: "call-1",
		Content:   []llm.ContentBlock{llm.TextBlock(`{"account":{"password":"` + password + `","provider_token":"` + token + `"}}`)},
	}}}
	redactor.Redact(result)
	body := result.Content[0].Content[0].Text
	if strings.Contains(body, password) || strings.Contains(body, token) {
		t.Fatalf("the result kept a credential: %s", body)
	}
	if body != transcriptWithheld {
		t.Fatalf("result text = %q, want the withheld marker", body)
	}
}

// Other tools' results must not be touched: the transcript is the replay/audit record.
func TestAccountTranscriptRedactorLeavesOtherToolsAlone(t *testing.T) {
	redactor := NewAccountTranscriptRedactor()
	call := &llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{
		Type: llm.BlockToolUse, ID: "call-2", Name: "bash", Input: json.RawMessage(`{"command":"ls"}`),
	}}}
	redactor.Redact(call)
	result := &llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{{
		Type: llm.BlockToolResult, ToolUseID: "call-2",
		Content: []llm.ContentBlock{llm.TextBlock("file.txt")},
	}}}
	redactor.Redact(result)
	if got := result.Content[0].Content[0].Text; got != "file.txt" {
		t.Fatalf("a non-account result was redacted: %q", got)
	}
}

// An unreferenced tool result (no account call) stays as it is, so the redactor cannot
// silently blank unrelated history if the id set is empty.
func TestAccountTranscriptRedactorIgnoresUnmatchedResults(t *testing.T) {
	redactor := NewAccountTranscriptRedactor()
	result := &llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{{
		Type: llm.BlockToolResult, ToolUseID: "unknown",
		Content: []llm.ContentBlock{llm.TextBlock("important output")},
	}}}
	redactor.Redact(result)
	if got := result.Content[0].Content[0].Text; got != "important output" {
		t.Fatalf("an unmatched result was redacted: %q", got)
	}
}

// The llm_records half of the same finding: the recorder stores the whole request, so
// the stateless scrubber must rebuild the account-call set from the list it is given.
func TestRedactAccountMessagesScrubsAWholeRequestHistory(t *testing.T) {
	const password = "unit-test-password-7d557f70"
	history := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{
			Type: llm.BlockToolUse, ID: "call-9", Name: accountToolName,
			Input: json.RawMessage(`{"action":"get","id":"acct-9","reveal":true}`),
		}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{
			Type: llm.BlockToolResult, ToolUseID: "call-9",
			Content: []llm.ContentBlock{llm.TextBlock(`{"account":{"password":"` + password + `"}}`)},
		}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock("and now continue")}},
	}
	redacted := RedactAccountMessages(history)
	if len(redacted) != len(history) {
		t.Fatalf("message count changed: %d -> %d", len(history), len(redacted))
	}
	encoded, err := json.Marshal(redacted)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), password) {
		t.Fatalf("the request history kept the credential: %s", encoded)
	}
	if !strings.Contains(string(encoded), "and now continue") {
		t.Fatalf("an ordinary message was dropped: %s", encoded)
	}
	// The caller's slice must be untouched: it is fed to the provider next.
	original, err := json.Marshal(history)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(original), password) {
		t.Fatal("the scrubber mutated the live request history")
	}
}
