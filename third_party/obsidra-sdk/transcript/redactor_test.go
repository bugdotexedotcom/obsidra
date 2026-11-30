package transcript

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obsidra-sdk/llm"
)

// The store's redactor hook is what makes the agent's account scrubber effective: the
// record is rewritten on the way to disk, and the caller's own history stays intact.
func TestAppendAppliesTheRedactorToTheDurableCopyOnly(t *testing.T) {
	store := NewStore(t.TempDir())
	const secret = "unit-test-password-7d557f70"
	store.SetRedactor(func(message *llm.Message) {
		for i := range message.Content {
			if message.Content[i].Type == llm.BlockToolResult {
				message.Content[i].Content = []llm.ContentBlock{llm.TextBlock("[withheld]")}
			}
		}
	})

	live := &llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{{
		Type:      llm.BlockToolResult,
		ToolUseID: "call-1",
		Content:   []llm.ContentBlock{llm.TextBlock("password=" + secret)},
	}}}
	path := store.MainPath("session-redact")
	if err := store.Append(path, Record{Type: "message", Message: live}); err != nil {
		t.Fatalf("append: %v", err)
	}

	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(written), secret) {
		t.Fatalf("the transcript kept the credential: %s", written)
	}
	if !strings.Contains(string(written), "[withheld]") {
		t.Fatalf("the redacted marker is missing: %s", written)
	}
	// The caller's message must be untouched: it is the live conversation.
	if got := live.Content[0].Content[0].Text; !strings.Contains(got, secret) {
		t.Fatalf("the redactor mutated the caller's live message: %q", got)
	}
	if mode := fileMode(t, path); mode != 0o600 {
		t.Fatalf("transcript mode = %o, want 600", mode)
	}
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

var _ = filepath.Join

// A Store constructed WITHOUT SetRedactor must still be safe once the process installs a
// default: the review's canary repro builds its own store, which is exactly how a future
// caller would, and it wrote the credential to disk.
func TestDefaultRedactorAppliesToStoresWithoutOne(t *testing.T) {
	SetDefaultRedactor(func(message *llm.Message) {
		for i := range message.Content {
			if message.Content[i].Type == llm.BlockToolResult {
				message.Content[i].Content = []llm.ContentBlock{llm.TextBlock("[default-withheld]")}
			}
		}
	})
	t.Cleanup(func() { SetDefaultRedactor(nil) })

	store := NewStore(t.TempDir()) // deliberately no SetRedactor
	const secret = "unit-test-password-7d557f70"
	path := store.MainPath("session-default")
	live := &llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{{
		Type: llm.BlockToolResult, ToolUseID: "call-1",
		Content: []llm.ContentBlock{llm.TextBlock("password=" + secret)},
	}}}
	if err := store.Append(path, Record{Type: "message", Message: live}); err != nil {
		t.Fatalf("append: %v", err)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(written), secret) {
		t.Fatalf("a store without its own redactor wrote the credential: %s", written)
	}
	if !strings.Contains(string(written), "[default-withheld]") {
		t.Fatalf("the default redactor did not run: %s", written)
	}
	// A store's own redactor still wins over the default.
	own := NewStore(t.TempDir())
	own.SetRedactor(func(message *llm.Message) {
		for i := range message.Content {
			message.Content[i].Content = []llm.ContentBlock{llm.TextBlock("[own-withheld]")}
		}
	})
	ownPath := own.MainPath("session-own")
	if err := own.Append(ownPath, Record{Type: "message", Message: live}); err != nil {
		t.Fatal(err)
	}
	ownWritten, _ := os.ReadFile(ownPath)
	if !strings.Contains(string(ownWritten), "[own-withheld]") {
		t.Fatalf("the store's own redactor was ignored: %s", ownWritten)
	}
}
