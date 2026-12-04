package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// artifactServer serves fixture bytes as the host-fetched artifact.
func artifactServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// The positive case: the command reads the host-fetched artifact and reproduces the
// evidence text; the mutated copy no longer produces it, so the receipt passes. This is
// what lets an APK/offline finding be verified without any HTTP proof traffic.
func TestArtifactReceiptVerifiesArtifactDependentCommand(t *testing.T) {
	const evidence = "the decrypted secret is I want to believe"
	// The phrase sits at the start so the mutated copy (one byte flipped mid-file) is
	// guaranteed to destroy it and the command to fail its assertion.
	artifact := "I want to believe\n" + strings.Repeat("padding line for the mutation control\n", 4)
	srv := artifactServer(t, artifact)
	receipt, err := executeArtifactReceipt(context.Background(), srv.Client(),
		srv.URL+"/app.apk",
		`grep -q "I want to believe" "$ARTIFACT_FILE" && cat "$ARTIFACT_FILE"`,
		"the decrypted secret is I want to believe", 30*time.Second, nil)
	// The expected text is not in the artifact, only the claim; this run must fail on the
	// real artifact, which is the point: the command must print what it claims.
	if err == nil {
		t.Fatalf("expected a real-artifact mismatch, got receipt %+v", receipt)
	}

	// Correct form: the command derives the evidence from the artifact bytes.
	receipt, err = executeArtifactReceipt(context.Background(), srv.Client(),
		srv.URL+"/app.apk",
		`test "$(head -n1 "$ARTIFACT_FILE")" = "I want to believe" && printf '%s\n' "verified: $(head -n1 "$ARTIFACT_FILE")"`,
		"verified: I want to believe", 30*time.Second, nil)
	if err != nil {
		t.Fatalf("artifact-dependent command was refused: %v", err)
	}
	if !receipt.ControlOK {
		t.Fatal("receipt did not record the passing control")
	}
	if receipt.ArtifactSHA256 == "" {
		t.Fatal("receipt has no artifact hash")
	}
	if !strings.Contains(receipt.OriginalOutput, "verified: I want to believe") {
		t.Fatalf("original output = %q", receipt.OriginalOutput)
	}
}

// The negative control is the whole integrity argument: a command that merely prints the
// expected text reproduces it from the mutated artifact too, so it is refused even though
// the original run "matched".
func TestArtifactReceiptRefusesEchoOnlyCommand(t *testing.T) {
	srv := artifactServer(t, "I want to believe\n")
	_, err := executeArtifactReceipt(context.Background(), srv.Client(),
		srv.URL+"/app.apk",
		`printf 'the secret is I want to believe\n'`,
		"the secret is I want to believe", 30*time.Second, nil)
	if err == nil {
		t.Fatal("an echo-only command passed the mutation control")
	}
	if !strings.Contains(err.Error(), "negative control failed") {
		t.Fatalf("refusal = %v, want the negative-control reason", err)
	}
}

// A command whose output does not contain the claim cannot record a receipt.
func TestArtifactReceiptRequiresExpectedOutput(t *testing.T) {
	srv := artifactServer(t, "unrelated bytes\n")
	_, err := executeArtifactReceipt(context.Background(), srv.Client(),
		srv.URL+"/app.apk",
		`cat "$ARTIFACT_FILE"`, "a claim that is not there", 30*time.Second, nil)
	if err == nil {
		t.Fatal("a command that never produced the claim passed")
	}
	if !strings.Contains(err.Error(), "not produced by the real artifact") {
		t.Fatalf("refusal = %v", err)
	}
}

// The artifact must be host-fetched from the URL itself: an off-origin redirect would let
// the reviewer prove the claim against bytes fetched from a different server.
func TestArtifactReceiptRefusesOffOriginRedirect(t *testing.T) {
	off := artifactServer(t, "I want to believe\n")
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, off.URL+"/artifact", http.StatusFound)
	}))
	t.Cleanup(redirect.Close)
	_, err := executeArtifactReceipt(context.Background(), redirect.Client(),
		redirect.URL+"/app.apk",
		`cat "$ARTIFACT_FILE"`, "I want to believe", 30*time.Second, nil)
	if err == nil {
		t.Fatal("an off-origin artifact redirect was followed")
	}
}

// The receipt command is written by the reviewer model and executed by the host.
// Before this guard it inherited os.Environ(): the server's own LLM keys, Postgres
// DSN and master-key path were readable by model-authored bash. This is the same
// executor class as the agent shell, so it must be tested the same way.
func TestReceiptCommandDoesNotInheritServerSecrets(t *testing.T) {
	const marker = "I want to believe"
	srv := artifactServer(t, marker+"\n")
	receipt, err := executeArtifactReceipt(context.Background(), srv.Client(),
		srv.URL+"/app.apk",
		`cat "$ARTIFACT_FILE"; env`,
		marker, 30*time.Second, nil)
	if err != nil {
		t.Fatalf("artifact-dependent command was refused: %v", err)
	}
	for _, secret := range []string{"ANTHROPIC_API_KEY=", "OPENAI_API_KEY=", "OBSIDRA_PG_DSN=", "OBSIDRA_MASTER_KEY", "GPG_KEY="} {
		if strings.Contains(receipt.OriginalOutput, secret) {
			t.Fatalf("receipt command inherited server secret %q", secret)
		}
	}
}
