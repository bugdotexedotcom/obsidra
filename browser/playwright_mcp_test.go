package browser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Review finding p3-core-09: the file reference in a Playwright tool result was taken
// as a path and read with no containment, so "../../etc/passwd" and absolute paths were
// read from outside the workspace (and with no size cap).
func TestPlaywrightLinkedPathStaysInsideTheWorkspace(t *testing.T) {
	// A real workspace whose PARENT holds a real file, so "../x" resolves and the
	// containment check is what refuses it - not a missing file.
	root := t.TempDir()
	workspace := filepath.Join(root, "ws")
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	sibling := filepath.Join(root, "secret.txt")
	if err := os.WriteFile(sibling, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "page-1.png"), []byte("png"), 0o600); err != nil {
		t.Fatal(err)
	}
	escape := filepath.Join(workspace, "escape.png")
	symlinked := os.Symlink(sibling, escape) == nil
	session := &playwrightSession{workspace: workspace}

	got, err := session.linkedPath("- [Screenshot](./page-1.png)")
	if err != nil {
		t.Fatalf("a legitimate artifact must resolve: %v", err)
	}
	if !strings.HasSuffix(got, "page-1.png") {
		t.Fatalf("resolved %q", got)
	}

	hostile := []string{
		"- [x](../secret.txt)",   // real file, one level up
		"- [x](" + sibling + ")", // real file, absolute
		"- [x](/etc/hosts)",      // real file, absolute system path
	}
	if symlinked {
		hostile = append(hostile, "- [x](./escape.png)") // symlink out of the workspace
	}
	for _, reference := range hostile {
		if _, err := session.linkedPath(reference); err == nil {
			t.Fatalf("%q must be refused: the file exists and is outside the workspace", reference)
		}
	}
}
