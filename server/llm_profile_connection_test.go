package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// A profile-only connection test must exercise the stored profile itself, not
// ConfigFrom's empty-form defaults (Anthropic + Claude + api.anthropic.com).
func TestLLMConnectionTestUsesStoredProfile(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// Registered as a cleanup, not deferred: a deferred Close runs before every
	// t.Cleanup, so the database cleanups below would hit a closed pool, fail
	// silently and strand their rows in the shared test database.
	t.Cleanup(func() { _ = m.Close() })

	var gotPath, gotAuth, gotModel string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path != "/chat/completions" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"wrong provider endpoint"}}`))
			return
		}
		var body struct {
			Model  string `json:"model"`
			Stream bool   `json:"stream"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotModel = body.Model
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"test","object":"chat.completion","created":1,"model":"stored-model","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
	}))
	defer upstream.Close()
	// Make the pre-fix Anthropic default fail immediately and locally rather than
	// depending on api.anthropic.com or external network conditions.
	t.Setenv("ANTHROPIC_BASE_URL", upstream.URL)

	profileID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "stored-openai-profile-" + itoaTest(time.Now().UnixNano()), Format: "openai", BaseURL: upstream.URL,
		Model: "stored-model", APIKey: "stored-key", Streaming: false,
	})
	if err != nil {
		t.Fatalf("save profile: %v", err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, profileID) })

	s := newQuietServer(t, m, t.TempDir(), t.TempDir(), t.TempDir())
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	body, _ := json.Marshal(map[string]any{"profile_id": profileID})
	req := httptest.NewRequest(http.MethodPost, "/api/llm/test", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	var out struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
		Model string `json:"model"`
		Reply string `json:"reply"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v (%s)", err, rec.Body.String())
	}
	if !out.OK {
		t.Fatalf("stored profile test failed: %s", out.Error)
	}
	if gotPath != "/chat/completions" {
		t.Fatalf("wrong provider endpoint: %q", gotPath)
	}
	if gotAuth != "Bearer stored-key" {
		t.Fatalf("stored key not used: %q", gotAuth)
	}
	if gotModel != "stored-model" || out.Model != "stored-model" {
		t.Fatalf("stored model not used: upstream=%q response=%q", gotModel, out.Model)
	}
	if strings.TrimSpace(out.Reply) == "" {
		t.Fatalf("empty model reply: %+v", out)
	}
}
