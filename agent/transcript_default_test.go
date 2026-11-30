package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obsidra-sdk/llm"
	"obsidra-sdk/transcript"
)

// Audit fix (23ab520): the account scrubber was installed per store by the server wiring,
// so a Store constructed anywhere else wrote revealed credentials to disk. It is now a
// process default; this test proves a store nobody configured is still scrubbed.
func TestTranscriptProcessDefaultProtectsAnUnconfiguredStore(t *testing.T) {
	transcript.SetDefaultRedactor(NewAccountTranscriptRedactor().Redact)
	t.Cleanup(func() { transcript.SetDefaultRedactor(nil) })

	const password = "unit-test-password-default-scrubber"
	dir := t.TempDir()
	store := transcript.NewStore(dir) // deliberately no SetRedactor
	live := &llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{{
		Type:      llm.BlockToolUse,
		ID:        "call-default",
		Name:      accountToolName,
		Content:   nil,
		ToolUseID: "",
	}}}
	// The result message is what carries the secret.
	result := &llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{{
		Type:      llm.BlockToolResult,
		ToolUseID: "call-default",
		Content:   []llm.ContentBlock{llm.TextBlock(`{"account":{"password":"` + password + `"}}`)},
	}}}
	path := store.MainPath("session-default")
	if err := store.Append(path, transcript.Record{Type: "message", Message: live}); err != nil {
		t.Fatal(err)
	}
	if err := store.Append(path, transcript.Record{Type: "message", Message: result}); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(filepath.Join(dir, "session-default.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(written), password) {
		t.Fatalf("an unconfigured store wrote the credential: %s", written)
	}
}
