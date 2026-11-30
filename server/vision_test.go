package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"obsidra/agent"
	"obsidra/db"
)

// visionTestServer builds a Server with only the DB wired, which is all the
// vision setting handlers and the analysis method touch. The stored setting is
// global to the shared test database, so every test restores what it found.
func visionTestServer(t *testing.T) *Server {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := &Server{m: m}
	previous, had, _ := m.pg.GetSetting(visionProfileSetting)
	t.Cleanup(func() {
		if had {
			_ = m.pg.SetSetting(visionProfileSetting, previous)
			return
		}
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, visionProfileSetting)
	})
	return s
}

// visionTestProfile stores a profile the vision lane can use and removes it at
// the end of the test.
func visionTestProfile(t *testing.T, s *Server, format, baseURL string) int64 {
	t.Helper()
	id, err := s.m.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("vision-test-%d", time.Now().UnixNano()), Format: format,
		BaseURL: baseURL, Model: "vision-test-model", APIKey: "sk-vision-test",
	})
	if err != nil {
		t.Fatalf("save profile: %v", err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteProfile(id) })
	return id
}

func putVisionProfileID(t *testing.T, s *Server, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/api/vision", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.putVision(rec, req)
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func getVisionProfileID(t *testing.T, s *Server) map[string]any {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/vision", nil)
	rec := httptest.NewRecorder()
	s.getVision(rec, req)
	out := map[string]any{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode vision setting: %v (%s)", err, rec.Body.String())
	}
	return out
}

func visionStoredProfileID(t *testing.T, s *Server) string {
	t.Helper()
	raw, _, err := s.m.pg.GetSetting(visionProfileSetting)
	if err != nil {
		t.Fatalf("read stored setting: %v", err)
	}
	return strings.TrimSpace(raw)
}

// TestVisionProfileSettingRoundTrip proves the setting survives GET/PUT and
// accepts every wire format the lane can speak.
func TestVisionProfileSettingRoundTrip(t *testing.T) {
	s := visionTestServer(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"unused"}}]}`)
	}))
	defer upstream.Close()

	for _, format := range []string{"openai", "openai-responses", "anthropic"} {
		t.Run(format, func(t *testing.T) {
			id := visionTestProfile(t, s, format, upstream.URL)
			code, out := putVisionProfileID(t, s, fmt.Sprintf(`{"profile_id":%d}`, id))
			if code != http.StatusOK {
				t.Fatalf("PUT = %d (%v), want 200", code, out)
			}
			if got, _ := out["profile_id"].(float64); int64(got) != id {
				t.Fatalf("PUT echoed profile_id = %v, want %d", out["profile_id"], id)
			}
			if got, _ := getVisionProfileID(t, s)["profile_id"].(float64); int64(got) != id {
				t.Fatalf("GET profile_id = %v, want %d", got, id)
			}
			if stored := visionStoredProfileID(t, s); stored != strconv.FormatInt(id, 10) {
				t.Fatalf("stored setting = %q, want %d", stored, id)
			}
		})
	}

	// profile_id 0 is the explicit "unbind" state, not an error.
	if code, out := putVisionProfileID(t, s, `{"profile_id":0}`); code != http.StatusOK {
		t.Fatalf("PUT unbind = %d (%v), want 200", code, out)
	}
	if got, _ := getVisionProfileID(t, s)["profile_id"].(float64); got != 0 {
		t.Fatalf("GET after unbind = %v, want 0", got)
	}
}

// TestVisionProfileSettingRejectsUnknownProfile proves a write naming a profile
// that does not exist is refused and leaves the previous binding untouched.
func TestVisionProfileSettingRejectsUnknownProfile(t *testing.T) {
	s := visionTestServer(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"unused"}}]}`)
	}))
	defer upstream.Close()
	valid := visionTestProfile(t, s, "openai", upstream.URL)
	if code, out := putVisionProfileID(t, s, fmt.Sprintf(`{"profile_id":%d}`, valid)); code != http.StatusOK {
		t.Fatalf("seed PUT = %d (%v)", code, out)
	}
	wantStored := strconv.FormatInt(valid, 10)

	cases := []struct{ name, body string }{
		{"an unknown id", `{"profile_id":4611686018427387904}`},
		{"a negative id", `{"profile_id":-3}`},
		{"not JSON", `{`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if code, _ := putVisionProfileID(t, s, tc.body); code != http.StatusBadRequest {
				t.Fatalf("PUT %s = %d, want 400", tc.body, code)
			}
			if stored := visionStoredProfileID(t, s); stored != wantStored {
				t.Fatalf("a rejected write changed the binding from %q to %q", wantStored, stored)
			}
		})
	}
}

// TestVisionAnalyzeRejectsUnusableProfile covers the settings states the tool
// surfaces to the operator: nothing bound and a profile with no key.
func TestVisionAnalyzeRejectsUnusableProfile(t *testing.T) {
	s := visionTestServer(t)
	runDir := t.TempDir()
	imgPath := filepath.Join(runDir, "shot.png")
	writeVisionTestPNG(t, imgPath, 20, 20)

	if _, err := s.analyzeImage(t.Context(), "", "shot.png", "q"); err == nil || !strings.Contains(err.Error(), "run directory") {
		t.Fatalf("missing run directory error = %v, want a message naming the run directory", err)
	}

	if err := s.m.pg.SetSetting(visionProfileSetting, "0"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.analyzeImage(t.Context(), runDir, "shot.png", "q"); err == nil || !strings.Contains(err.Error(), "vision profile") {
		t.Fatalf("unbound error = %v, want a message naming the vision profile", err)
	}

	noKey, err := s.m.pg.SaveProfile(&db.LLMProfile{Name: fmt.Sprintf("vision-nokey-%d", time.Now().UnixNano()), Format: "openai", Model: "m"})
	if err != nil {
		t.Fatalf("save keyless profile: %v", err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteProfile(noKey) })
	if err := s.m.pg.SetSetting(visionProfileSetting, strconv.FormatInt(noKey, 10)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.analyzeImage(t.Context(), runDir, "shot.png", "q"); err == nil || !strings.Contains(err.Error(), "API key") {
		t.Fatalf("keyless error = %v, want a message naming the missing API key", err)
	}
}

func writeVisionTestPNG(t *testing.T, path string, w, h int) {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{R: 20, G: 120, B: 220, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode fixture: %v", err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
}

// TestVisionAnalyzeConfinesPathToRunDir proves the lane reads only inside the
// run directory, refuses absolute and relative escapes, and that an accepted
// image is sent as image content and metered as the vision lane.
func TestVisionAnalyzeConfinesPathToRunDir(t *testing.T) {
	s := visionTestServer(t)

	var calls int
	var lastBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		raw, _ := io.ReadAll(r.Body)
		lastBody = string(raw)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"an admin console with a settings form"}}],"usage":{"prompt_tokens":12,"completion_tokens":5}}`)
	}))
	defer upstream.Close()

	profileID := visionTestProfile(t, s, "openai", upstream.URL)
	if err := s.m.pg.SetSetting(visionProfileSetting, strconv.FormatInt(profileID, 10)); err != nil {
		t.Fatal(err)
	}

	base := t.TempDir()
	runDir := filepath.Join(base, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(runDir, "screenshot.png")
	writeVisionTestPNG(t, inside, 200, 120)
	outside := filepath.Join(base, "outside.png")
	writeVisionTestPNG(t, outside, 200, 120)

	// Attribute the usage row to a unique task id so the test can prove the
	// metering row and clean up after itself.
	taskID := time.Now().UnixNano()
	taskKey := strconv.FormatInt(taskID, 10)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID, ExplorationID: taskID})
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskKey) })

	text, err := s.analyzeImage(ctx, runDir, "screenshot.png", "what is this page?")
	if err != nil {
		t.Fatalf("analysis of an image inside the run directory failed: %v", err)
	}
	if text != "an admin console with a settings form" {
		t.Fatalf("summary = %q", text)
	}
	if calls != 1 {
		t.Fatalf("provider calls = %d, want 1", calls)
	}
	if !strings.Contains(lastBody, "data:image/jpeg;base64,") {
		t.Fatalf("image was not sent as image content:\n%s", lastBody)
	}
	if !strings.Contains(lastBody, "what is this page?") {
		t.Fatalf("prompt was not sent:\n%s", lastBody)
	}

	var worker, model, status string
	var inTokens, outTokens int
	if err := s.m.pg.QueryRow(`SELECT worker, model, status, input_tokens, output_tokens FROM llm_usage WHERE task_id=$1`, taskKey).
		Scan(&worker, &model, &status, &inTokens, &outTokens); err != nil {
		t.Fatalf("vision usage was not metered: %v", err)
	}
	if worker != "vision" || model != "vision-test-model" || status != "ok" || inTokens != 12 || outTokens != 5 {
		t.Fatalf("usage row = %s/%s/%s/%d/%d", worker, model, status, inTokens, outTokens)
	}

	// An absolute path inside the run directory is accepted as the same file.
	if _, err := s.analyzeImage(ctx, runDir, inside, "which form is shown?"); err != nil {
		t.Fatalf("absolute path inside the run directory was refused: %v", err)
	}
	before := calls

	escapes := []struct{ name, path string }{
		{"absolute path outside", outside},
		{"relative traversal", "../outside.png"},
	}
	if link := filepath.Join(runDir, "link.png"); os.Symlink(outside, link) == nil {
		escapes = append(escapes, struct{ name, path string }{"symlink out of the directory", "link.png"})
	}
	for _, tc := range escapes {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.analyzeImage(ctx, runDir, tc.path, "q"); err == nil {
				t.Fatalf("analysis accepted %s", tc.path)
			} else if !strings.Contains(err.Error(), "run directory") {
				t.Fatalf("error for %s = %v, want it to mention the run directory", tc.path, err)
			}
		})
	}
	if calls != before {
		t.Fatalf("a refused path still reached the provider (%d calls before, %d after)", before, calls)
	}
}

// TestVisionFormatCapable pins the formats the setting accepts. The analyst
// restriction exists because a format without image content would turn the lane
// into a text model reading filenames.
func TestVisionFormatCapable(t *testing.T) {
	for _, format := range []string{"anthropic", "openai", "openai-responses", " OpenAI "} {
		if !visionFormatCapable(format) {
			t.Fatalf("format %q was rejected, want it accepted", format)
		}
	}
	for _, format := range []string{"", "gemini", "azure-openai"} {
		if visionFormatCapable(format) {
			t.Fatalf("format %q was accepted, want it rejected", format)
		}
	}
}

// Auto-approve is opt-in and must survive a round trip, while a client that only knows the
// profile id must not change the stored mode.
func TestVisionAutoApproveSetting(t *testing.T) {
	s := visionTestServer(t)
	previous, had, _ := s.m.pg.GetSetting(visionAutoApproveSetting)
	t.Cleanup(func() {
		if had {
			_ = s.m.pg.SetSetting(visionAutoApproveSetting, previous)
			return
		}
		_, _ = s.m.pg.Exec(`DELETE FROM settings WHERE key = $1`, visionAutoApproveSetting)
	})

	// The shared dev DB may already carry a configured mode; this test asserts the
	// default, so establish it here (the cleanup above restores the prior value).
	if _, err := s.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, visionAutoApproveSetting); err != nil {
		t.Fatalf("reset auto_approve setting: %v", err)
	}
	if body := getVisionProfileID(t, s); body["auto_approve"] != false {
		t.Fatalf("auto_approve must default to false, got %v", body["auto_approve"])
	}
	if code, body := putVisionProfileID(t, s, `{"profile_id":0,"auto_approve":true}`); code != 200 || body["auto_approve"] != true {
		t.Fatalf("PUT auto_approve=true -> %d %v", code, body)
	}
	// A client that does not send the field keeps the stored mode.
	if code, body := putVisionProfileID(t, s, `{"profile_id":0}`); code != 200 || body["auto_approve"] != true {
		t.Fatalf("PUT without the field changed the mode: %d %v", code, body)
	}
	if code, body := putVisionProfileID(t, s, `{"profile_id":0,"auto_approve":false}`); code != 200 || body["auto_approve"] != false {
		t.Fatalf("PUT auto_approve=false -> %d %v", code, body)
	}
	// The authorizer reads the same setting.
	if visionAutoApproveFor(s.m) {
		t.Error("auto approve reported on while the setting is false")
	}
	if err := s.m.pg.SetSetting(visionAutoApproveSetting, "true"); err != nil {
		t.Fatal(err)
	}
	if !visionAutoApproveFor(s.m) {
		t.Error("auto approve reported off while the setting is true")
	}
	if !s.visionAutoApprove() {
		t.Error("the Server reader and the manager reader disagree")
	}
}

// TestReadVisionImageRoots: a worker may analyze an image from its run directory OR
// from the task's protected evidence tree (browser screenshots), while traversal and
// symlink escapes stay refused and a missing file says so.
func TestReadVisionImageRoots(t *testing.T) {
	runDir := t.TempDir()
	evidenceRoot := filepath.Join(t.TempDir(), "tasks", "448")
	if err := os.MkdirAll(filepath.Join(evidenceRoot, "browser", "26", "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "run.png"), []byte("run-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	shot := filepath.Join(evidenceRoot, "browser", "26", "evidence", "screenshot.png")
	if err := os.WriteFile(shot, []byte("shot-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}

	if raw, err := readVisionImage(runDir, "run.png", evidenceRoot); err != nil || string(raw) != "run-bytes" {
		t.Fatalf("relative run image = %q, %v", raw, err)
	}
	if raw, err := readVisionImage(runDir, filepath.Join(runDir, "run.png"), evidenceRoot); err != nil || string(raw) != "run-bytes" {
		t.Fatalf("absolute run image = %q, %v", raw, err)
	}
	if raw, err := readVisionImage(runDir, shot, evidenceRoot); err != nil || string(raw) != "shot-bytes" {
		t.Fatalf("evidence screenshot = %q, %v", raw, err)
	}
	if _, err := readVisionImage(runDir, shot); err == nil || !strings.Contains(err.Error(), "must be inside") {
		t.Fatalf("evidence screenshot without the extra root must be refused, got %v", err)
	}
	outside := filepath.Join(filepath.Dir(evidenceRoot), "secret.png")
	if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readVisionImage(runDir, outside, evidenceRoot); err == nil || !strings.Contains(err.Error(), "must be inside") {
		t.Fatalf("outside path must be refused, got %v", err)
	}
	link := filepath.Join(evidenceRoot, "link.png")
	if err := os.Symlink(outside, link); err == nil {
		if _, err := readVisionImage(runDir, link, evidenceRoot); err == nil {
			t.Fatal("a symlink inside the evidence root must not escape it")
		}
	}
	if _, err := readVisionImage(runDir, "missing.png", evidenceRoot); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("missing run image must report not-found, got %v", err)
	}
}
