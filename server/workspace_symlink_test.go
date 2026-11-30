package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func wsTestServer(root string) *Server {
	return &Server{m: &Manager{dir: root}}
}

// TestWsResolveRejectsSymlinkEscape: the work dir is shared with an agent that
// has shell access, so a symlink planted inside it (ln -s /etc/passwd
// workspace/leak) must not turn the file API into a reader for whatever the
// process can reach. Every path string here stays lexically under the root;
// only resolving the real target catches the escape.
func TestWsResolveRejectsSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	s := wsTestServer(root)
	for _, rel := range []string{"escape/secret.txt", "escape", "escape/missing.txt"} {
		if _, ok := s.wsResolve(rel); ok {
			t.Errorf("wsResolve(%q) = ok through a symlink pointing outside the work dir", rel)
		}
	}
}

// TestWsResolveAllowsSymlinkStayingInside: an alias that resolves back inside
// the work dir is still workspace content and must keep working.
func TestWsResolveAllowsSymlinkStayingInside(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	s := wsTestServer(root)
	if _, ok := s.wsResolve("alias/x.txt"); !ok {
		t.Fatal("wsResolve rejected a symlink that resolves to a path inside the work dir")
	}
}

// TestWsResolveClampsLexicalTraversal: the existing semantics neutralise ".."
// by re-rooting the cleaned path, so the result stays inside the work dir
// rather than being rejected. Pin that while touching the function.
func TestWsResolveClampsLexicalTraversal(t *testing.T) {
	root := t.TempDir()
	s := wsTestServer(root)
	abs, ok := s.wsResolve("../outside.txt")
	if !ok {
		t.Fatal("lexical traversal is clamped into the root, not rejected")
	}
	if abs != filepath.Join(root, "outside.txt") {
		t.Fatalf("wsResolve(\"../outside.txt\") = %q, want the path clamped under the work dir", abs)
	}
}

// TestWsResolveAllowsMissingWriteTarget: write and mkdir targets do not exist
// yet, and the check must not reject them just because the leaf is absent.
func TestWsResolveAllowsMissingWriteTarget(t *testing.T) {
	root := t.TempDir()
	s := wsTestServer(root)
	if _, ok := s.wsResolve("newdir/newfile.txt"); !ok {
		t.Fatal("a not-yet-existing path under the work dir must resolve")
	}
}

// TestWsResolveRejectsSymlinkIntoProtected: the protected-subtree rule is
// lexical, so a link planted under the work dir would still reach it through its
// real target. The real-path check must reject the link, not only the literal
// data/protected path.
func TestWsResolveRejectsSymlinkIntoProtected(t *testing.T) {
	root := t.TempDir()
	protected := filepath.Join(root, "data", "protected", "tasks", "7", "js")
	if err := os.MkdirAll(protected, 0o700); err != nil {
		t.Fatal(err)
	}
	body := filepath.Join(protected, "body.js")
	if err := os.WriteFile(body, []byte("var secret = 'canary'"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(body, filepath.Join(root, "leak.js")); err != nil {
		t.Fatal(err)
	}
	s := wsTestServer(root)
	if _, ok := s.wsResolve("leak.js"); ok {
		t.Fatal("wsResolve accepted a symlink whose real target is in data/protected")
	}
	// A link to a protected directory behaves the same way.
	if err := os.Symlink(filepath.Join(root, "data", "protected"), filepath.Join(root, "leakdir")); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.wsResolve("leakdir/tasks/7/js/body.js"); ok {
		t.Fatal("wsResolve accepted a path through a symlink to data/protected")
	}
}

// Review finding p3-policy-09(d): the workspace download set Content-Disposition but no
// X-Content-Type-Options, unlike the task-file endpoint. Attachment already prevents
// inline rendering; nosniff is the defence in depth that keeps a browser from
// second-guessing the type if the disposition is ever relaxed.
func TestWorkspaceDownloadSetsNosniff(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "artifact.html"), []byte("<script>alert(1)</script>"), 0o600); err != nil {
		t.Fatal(err)
	}
	server := wsTestServer(root)
	request := httptest.NewRequest(http.MethodGet, "/api/workspace/download?path=artifact.html", nil)
	recorder := httptest.NewRecorder()
	server.wsDownload(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("download status = %d (%s)", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if disposition := recorder.Header().Get("Content-Disposition"); !strings.Contains(disposition, "attachment") {
		t.Fatalf("Content-Disposition = %q, want attachment", disposition)
	}
}
