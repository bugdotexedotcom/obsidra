package pathguard

import (
	"os"
	"path/filepath"
	"testing"
)

// fixture builds a work dir and one protected file outside it.
func fixture(t *testing.T) (workDir, secret string) {
	t.Helper()
	workDir = t.TempDir()
	secretDir := t.TempDir()
	secret = filepath.Join(secretDir, "jwt.key")
	if err := os.WriteFile(secret, []byte("signing key"), 0o600); err != nil {
		t.Fatal(err)
	}
	return workDir, secret
}

func TestBlocksAbsoluteProtectedPath(t *testing.T) {
	workDir, secret := fixture(t)
	g := New(secret)
	if _, blocked := g.Blocked(secret, workDir); !blocked {
		t.Fatalf("absolute protected path %q was not blocked", secret)
	}
}

func TestBlocksRelativePathAgainstWorkingDir(t *testing.T) {
	workDir, secret := fixture(t)
	// Put the secret next to the work dir and reference it relatively, the shape
	// a tool call takes when it does not spell out an absolute path.
	rel, err := filepath.Rel(workDir, secret)
	if err != nil {
		t.Fatal(err)
	}
	g := New(secret)
	if _, blocked := g.Blocked(rel, workDir); !blocked {
		t.Fatalf("relative path %q resolving to the protected file was not blocked", rel)
	}
}

func TestBlocksSymlinkToProtectedFile(t *testing.T) {
	workDir, secret := fixture(t)
	link := filepath.Join(workDir, "leak")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	g := New(secret)
	if _, blocked := g.Blocked("leak", workDir); !blocked {
		t.Fatal("a symlink inside the work dir pointing at the protected file was not blocked")
	}
}

func TestBlocksDotDotTraversal(t *testing.T) {
	workDir, secret := fixture(t)
	// workDir/.. ; the secret lives in a sibling temp dir, so walk up and down.
	rel, err := filepath.Rel(workDir, secret)
	if err != nil {
		t.Fatal(err)
	}
	g := New(secret)
	if _, blocked := g.Blocked(filepath.Join("sub", "..", rel), workDir); !blocked {
		t.Fatalf("traversal path %q was not blocked", rel)
	}
}

func TestAllowsOrdinaryFile(t *testing.T) {
	workDir, secret := fixture(t)
	ordinary := filepath.Join(workDir, "notes.txt")
	if err := os.WriteFile(ordinary, []byte("target notes"), 0o644); err != nil {
		t.Fatal(err)
	}
	g := New(secret)
	if hit, blocked := g.Blocked("notes.txt", workDir); blocked {
		t.Fatalf("ordinary work-dir file was blocked as %q", hit)
	}
}

func TestAllowsSiblingWithSimilarName(t *testing.T) {
	workDir, secret := fixture(t)
	sibling := secret + ".bak"
	if err := os.WriteFile(sibling, []byte("backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := New(secret)
	if _, blocked := g.Blocked(sibling, workDir); blocked {
		t.Fatal("a file sharing the protected file's name prefix must not be blocked")
	}
}

func TestIgnoresEmptyPath(t *testing.T) {
	workDir, secret := fixture(t)
	g := New(secret)
	if _, blocked := g.Blocked("   ", workDir); blocked {
		t.Fatal("an empty path must not block")
	}
}

// TestDefaultExtraProtectsTranscriptAndProtectedSubtrees pins the production
// wiring shape: the data dir (a -data flag, not derivable from the executable)
// contributes two extra roots — the transcript store and the protected evidence
// subtree — and every path under them stays blocked, because transcripts hold
// revealed account credentials and the protected subtree holds raw capture
// bodies. A directory entry protects the whole subtree, not one file.
func TestDefaultExtraProtectsTranscriptAndProtectedSubtrees(t *testing.T) {
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	transcriptRoot := filepath.Join(dataDir, "transcripts")
	protectedRoot := filepath.Join(dataDir, "data", "protected")
	for _, p := range []string{
		filepath.Join(transcriptRoot, "sess-abc.jsonl"),
		filepath.Join(transcriptRoot, "sess-abc", "subagents", "agent-1.jsonl"),
		filepath.Join(protectedRoot, "tasks", "1", "js", "x.js"),
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("control-plane data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Task agents run with the data dir as their working directory.
	g := Default(transcriptRoot, protectedRoot)

	for _, p := range []string{
		filepath.Join(transcriptRoot, "sess-abc.jsonl"),
		filepath.Join(transcriptRoot, "sess-abc", "subagents", "agent-1.jsonl"),
		filepath.Join(protectedRoot, "tasks", "1", "js", "x.js"),
		// A write target that does not exist yet must be blocked too.
		filepath.Join(transcriptRoot, "other-session.jsonl"),
	} {
		if _, blocked := g.Blocked(p, dataDir); !blocked {
			t.Fatalf("path under a protected root was not blocked: %q", p)
		}
	}
	ordinary := filepath.Join(dataDir, "tasks", "7", "i42", "notes.txt")
	if err := os.MkdirAll(filepath.Dir(ordinary), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ordinary, []byte("target notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if hit, blocked := g.Blocked(ordinary, dataDir); blocked {
		t.Fatalf("ordinary task workspace file was blocked as %q", hit)
	}
}
