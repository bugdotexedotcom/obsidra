package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obsidra-sdk/llm"
	"obsidra-sdk/transcript"
)

// Audit fix (23ab520) wiring: NewManager installs the process-wide transcript redactor, so
// a Store constructed anywhere after startup (any future caller, any new session path) is
// scrubbed without having to opt in. This asserts the INSTALLATION, not the mechanism -
// agent's TestTranscriptProcessDefaultProtectsAnUnconfiguredStore covers the mechanism.
func TestNewManagerInstallsTheTranscriptDefaultRedactor(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	t.Cleanup(func() { transcript.SetDefaultRedactor(nil) })

	const password = "unit-test-password-manager-wiring"
	dir := t.TempDir()
	store := transcript.NewStore(dir) // no SetRedactor: rely on the process default
	call := &llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{
		Type: llm.BlockToolUse, ID: "call-1", Name: "obsidra_test_account",
		Input: []byte(`{"action":"get","id":"a1"}`),
	}}}
	result := &llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{{
		Type: llm.BlockToolResult, ToolUseID: "call-1",
		Content: []llm.ContentBlock{llm.TextBlock(`{"account":{"password":"` + password + `"}}`)},
	}}}
	path := store.MainPath("wiring")
	if err := store.Append(path, transcript.Record{Type: "message", Message: call}, transcript.Record{Type: "message", Message: result}); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(filepath.Join(dir, "wiring.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(written), password) {
		t.Fatalf("NewManager did not install the transcript redactor: %s", written)
	}
}
