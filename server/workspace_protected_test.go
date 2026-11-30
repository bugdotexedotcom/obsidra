package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// TestWorkspaceAPIRefusesProtectedSubtree proves the ordinary workspace
// list/read/download endpoints cannot serve the data/protected subtree
// (raw, unreviewed assessment artifacts such as exported JavaScript bodies).
// Those files require an explicit, audited reveal path — never the generic
// workspace browser.
func TestWorkspaceAPIRefusesProtectedSubtree(t *testing.T) {
	dir := t.TempDir()
	s := &Server{m: &Manager{dir: dir}}

	// Plant a protected JS body exactly where the exporter writes it.
	protected := filepath.Join(dir, "data", "protected", "tasks", "42", "js")
	if err := os.MkdirAll(protected, 0o700); err != nil {
		t.Fatal(err)
	}
	body := "var secret = 'aws-key-canary-0123456789abcdef';"
	file := filepath.Join(protected, "deadbeef.js")
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	// Plant an ordinary workspace file that must remain readable.
	normal := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(normal, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		rel  string
		ok   bool
	}{
		{"protected js body", "data/protected/tasks/42/js/deadbeef.js", false},
		{"protected root", "data/protected", false},
		{"protected trailing slash", "data/protected/", false},
		{"protected traversal into subtree", "data/tasks/../protected/tasks/42/js/deadbeef.js", false},
		{"protected dot-dot", "data/protected/../protected/tasks/42/js/deadbeef.js", false},
		{"protected double slash", "data//protected/tasks/42/js/deadbeef.js", false},
		{"climb above data lands outside subtree", "data/tasks/../../protected/elsewhere.js", true},
		{"normal file", "notes.txt", true},
		{"workspace root", "", true},
		{"data tasks", "data/tasks", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			abs, ok := s.wsResolve(tc.rel)
			if ok != tc.ok {
				t.Fatalf("wsResolve(%q) ok=%v, want %v", tc.rel, ok, tc.ok)
			}
			if tc.ok {
				return
			}
			// The resolved path must never land inside the protected subtree,
			// and the HTTP layer must refuse it too.
			if abs != "" {
				t.Fatalf("wsResolve(%q) returned non-empty abs %q for a rejected path", tc.rel, abs)
			}
		})
	}

	// Prove the actual HTTP endpoints refuse a protected pointer.
	for _, route := range []struct {
		method, path string
		handler      func(http.ResponseWriter, *http.Request)
	}{
		{http.MethodGet, "/api/workspace/read?path=data/protected/tasks/42/js/deadbeef.js", s.wsRead},
		{http.MethodGet, "/api/workspace/download?path=data/protected/tasks/42/js/deadbeef.js", s.wsDownload},
		{http.MethodGet, "/api/workspace/list?path=data/protected/tasks/42/js", s.wsList},
	} {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			req := httptest.NewRequest(route.method, route.path, nil)
			rec := httptest.NewRecorder()
			route.handler(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%q, want 400", rec.Code, rec.Body.String())
			}
		})
	}
}

// Review finding p2-js-10: the protected-subtree exclusion compared path SPELLING, so
// on a case-insensitive filesystem (macOS/Windows - where this is developed) a path
// spelled `Data/Protected/tasks/1/js/x.js` named the same inode and was served. The
// check now compares by device+inode.
func TestWsResolveRejectsCaseAliasesOfTheProtectedTree(t *testing.T) {
	root := t.TempDir()
	secret := filepath.Join(root, "data", "protected", "tasks", "1", "js", "x.js")
	if err := os.MkdirAll(filepath.Dir(secret), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Is this filesystem case-insensitive? Ask the filesystem, do not guess from GOOS.
	lowerInfo, err := os.Stat(secret)
	if err != nil {
		t.Fatal(err)
	}
	upperInfo, upperErr := os.Stat(filepath.Join(root, "Data", "Protected", "tasks", "1", "js", "x.js"))
	caseInsensitive := upperErr == nil && os.SameFile(lowerInfo, upperInfo)
	if !caseInsensitive {
		t.Skip("filesystem is case-sensitive, so a case alias is a different directory")
	}

	server := wsTestServer(root)
	for _, spelling := range []string{
		"data/protected/tasks/1/js/x.js",
		"Data/Protected/tasks/1/js/x.js",
		"DATA/PROTECTED/tasks/1/js/x.js",
	} {
		if _, ok := server.wsResolve(spelling); ok {
			t.Fatalf("%q must be refused: it names the protected subtree", spelling)
		}
	}
}
