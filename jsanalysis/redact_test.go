package jsanalysis

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Review finding p2-js-03 and Resolution 3: public output carries kind, source,
// line and fingerprint of a secret, never the value. The scanner honoured that for
// its own findings, but candidate URLs and recovered literal parameters were
// emitted verbatim - so a credential in a query string reached the js_pipeline tool
// result, the persisted analysis record, the recon observations and any asset
// promoted from them.

func analyzeBody(t *testing.T, body string) Result {
	t.Helper()
	sum := sha256.Sum256([]byte(body))
	result, err := Analyze(
		File{ID: 1, URL: "https://t.example/app.js", SHA256: hex.EncodeToString(sum[:])},
		[]byte(body),
		Options{BaseURL: "https://t.example/app.js"},
	)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	return result
}

func TestCandidatesRedactCredentialQueryValues(t *testing.T) {
	const canary = "sk_live_CANARYCANARY1234567890"
	const bearer = "eyJhbGciOiJIUzI1NiJ9.CANARYPAYLOADCANARY.CANARYSIGNATURECANARY"
	body := `fetch("https://api.example/v1/session?api_key=` + canary + `&user=42&auth=` + bearer + `");`
	result := analyzeBody(t, body)

	if len(result.Candidates) != 1 {
		t.Fatalf("candidates = %d, want the endpoint kept", len(result.Candidates))
	}
	candidate := result.Candidates[0]
	for _, secret := range []string{canary, bearer} {
		if strings.Contains(candidate.URL, secret) {
			t.Fatalf("the raw credential reached the candidate URL: %s", candidate.URL)
		}
	}
	// The endpoint shape survives: host, path and the innocuous parameter.
	for _, want := range []string{"https://api.example/v1/session", "user=42", "api_key="} {
		if !strings.Contains(candidate.URL, want) {
			t.Fatalf("redaction lost %q from %s", want, candidate.URL)
		}
	}
	// And it is reported, not silent.
	if result.Analysis.Status != "degraded" {
		t.Fatalf("status = %q, want degraded when credentials were redacted", result.Analysis.Status)
	}
	joined := strings.Join(result.Warnings, " ")
	if !strings.Contains(joined, "redacted") {
		t.Fatalf("warnings must say what was removed: %v", result.Warnings)
	}
	// The same credential can be counted twice - once in the URL and once in the
	// recovered parameter list - so the count is "at least the two we planted".
	redacted := 0
	switch counted := result.Analysis.Counts["redacted_secrets"].(type) {
	case int:
		redacted = counted
	case float64:
		redacted = int(counted)
	}
	if redacted < 2 {
		t.Fatalf("counts.redacted_secrets = %v, want at least 2", result.Analysis.Counts["redacted_secrets"])
	}
}

func TestCandidatesRedactCredentialLiteralParams(t *testing.T) {
	const canary = "hunter2-CANARY-password-value"
	body := `api.post("/login",{data:{password:"` + canary + `", user:"alice"}});`
	result := analyzeBody(t, body)
	if len(result.Candidates) != 1 {
		t.Fatalf("candidates = %d, want 1", len(result.Candidates))
	}
	raw, err := json.Marshal(result.Candidates)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), canary) {
		t.Fatalf("the raw credential reached the candidate parameters: %s", raw)
	}
	if !strings.Contains(string(raw), "alice") {
		t.Fatalf("redaction removed an innocuous value too: %s", raw)
	}
}

// An endpoint with nothing secret keeps its exact shape, including its query.
func TestCandidatesWithoutCredentialsAreUnchanged(t *testing.T) {
	body := `fetch("https://api.example/v1/items?page=2&limit=50");`
	result := analyzeBody(t, body)
	if len(result.Candidates) != 1 {
		t.Fatalf("candidates = %d, want 1", len(result.Candidates))
	}
	if got := result.Candidates[0].URL; got != "https://api.example/v1/items?page=2&limit=50" {
		t.Fatalf("an ordinary URL changed: %s", got)
	}
	if result.Analysis.Status != "analyzed" {
		t.Fatalf("status = %q, want analyzed", result.Analysis.Status)
	}
}

// Review finding p2-js-01: the literal scanner had no regex-literal state, so the
// two characters that end `/^https?:\/\//` looked like the start of a line comment.
// In a minified one-line bundle that swallowed the rest of the file: every endpoint
// after such a regex was lost, and the record still said "analyzed" with no warning.
func TestScannerSurvivesRegexLiteralsInMinifiedCode(t *testing.T) {
	cases := map[string]string{
		"axios isAbsoluteURL":   `function a(u){return /^([a-z][a-z\d+\-.]*:)?\/\//i.test(u)}fetch("/api/after-regex");`,
		"escaped slashes":       `var r=/\/\//;fetch("/api/after-escaped");`,
		"character class":       `var r=/[/]"/;fetch("/api/after-class");`,
		"division is not regex": `var half=total/2;fetch("/api/after-division");`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			result := analyzeBody(t, body)
			found := false
			for _, candidate := range result.Candidates {
				if strings.Contains(candidate.URL, "/api/after-") {
					found = true
				}
			}
			if !found {
				t.Fatalf("the endpoint after the slash was lost: candidates=%+v warnings=%v", result.Candidates, result.Warnings)
			}
		})
	}
}

// Review finding p2-js-02: the declaration search looked only at the last 8 KiB of
// the body while the decoder accepts inline maps up to 2 MiB. An inline base64 map
// is virtually always bigger than 8 KiB (a 400-source map is ~28 KB), so real inline
// maps were never detected, nothing warned, and the size bound plus the "inline
// base64" support were dead code for anything but toy inputs.
func TestInlineSourceMapIsDetectedAtRealisticSizes(t *testing.T) {
	build := func(sources int) (string, string) {
		names := make([]string, sources)
		for i := range names {
			names[i] = fmt.Sprintf("webpack:///./src/components/Component%03d/index.tsx", i)
		}
		payload, err := json.Marshal(map[string]any{"version": 3, "sources": names, "sourcesContent": nil, "mappings": "AAAA"})
		if err != nil {
			t.Fatal(err)
		}
		b64 := base64.StdEncoding.EncodeToString(payload)
		body := "console.log(1);\n//# sourceMappingURL=data:application/json;base64," + b64 + "\n"
		return body, names[0]
	}

	small, _ := build(2)
	result := analyzeBody(t, small)
	entry, ok := result.Analysis.Metadata["source_map"].(map[string]any)
	if !ok || entry["recovered"] != true {
		t.Fatalf("a small inline map must be recovered: %v", result.Analysis.Metadata["source_map"])
	}

	// A realistic map: ~28 KB of base64, far outside the old 8 KiB window.
	large, firstSource := build(400)
	result = analyzeBody(t, large)
	entry, ok = result.Analysis.Metadata["source_map"].(map[string]any)
	if !ok {
		t.Fatalf("a %d-byte inline map was not detected at all", len(large))
	}
	if entry["recovered"] != true {
		t.Fatalf("a realistic inline map must be recovered, entry=%v warnings=%v", entry, result.Warnings)
	}
	sources, _ := entry["sources"].([]any)
	if len(sources) == 0 || sources[0] != firstSource {
		t.Fatalf("recovered sources = %v, want the map's own list", sources)
	}
}

func TestSourceMapSourcesContentExtractsHiddenEndpoints(t *testing.T) {
	mapPayload, err := json.Marshal(map[string]any{
		"version": 3,
		"sources": []string{"webpack:///./src/api/admin.ts"},
		"sourcesContent": []string{
			`export async function exportUsers() { return fetch("https://api.example.com/v2/internal/admin/export", { method: "POST" }); }`,
		},
		"mappings": "AAAA",
	})
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(mapPayload)
	body := "console.log(1);\n//# sourceMappingURL=data:application/json;base64," + b64 + "\n"
	file := testFile("https://app.example.com/bundle.js", body)
	result, err := Analyze(file, []byte(body), Options{BaseURL: "https://app.example.com/bundle.js"})
	if err != nil {
		t.Fatalf("Analyze returned error: %v", err)
	}
	found := false
	for _, c := range result.Candidates {
		if c.URL == "https://api.example.com/v2/internal/admin/export" && c.Method == "POST" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("Analyze failed to extract endpoint from source map sourcesContent; got candidates=%+v", result.Candidates)
	}
}
