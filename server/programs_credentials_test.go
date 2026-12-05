package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// programPlatformsResponse is the payload shape the Programs page reads.
type programPlatformsResponse struct {
	Poll      map[string]programStatusPayload `json:"poll"`
	Platforms []string                        `json:"platforms"`
}

type programStatusPayload struct {
	Platform            string `json:"platform"`
	Configured          bool   `json:"configured"`
	Username            string `json:"username"`
	PlatformDisplayName string `json:"platform_display_name"`
}

func (f *apiFixture) do(method, path, body string) (int, string) {
	f.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+f.token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func (f *apiFixture) platformsPayload() programPlatformsResponse {
	f.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/programs", nil)
	req.Header.Set("Authorization", "Bearer "+f.token)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		f.t.Fatalf("GET /api/programs = %d: %s", rec.Code, rec.Body)
	}
	var out programPlatformsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		f.t.Fatalf("decode /api/programs: %v", err)
	}
	return out
}

// clearBugcrowdSettings keeps the shared test database from leaking credentials
// between runs.
func clearBugcrowdSettings(t *testing.T, f *apiFixture) {
	t.Helper()
	for _, key := range []string{
		settingProgramsBugcrowdAPIToken, settingProgramsBugcrowdSession, settingProgramsBugcrowdLabel, settingProgramsBugcrowdPublicOnly,
	} {
		if err := f.pg.SetSetting(key, ""); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBugcrowdCredentialsAcceptSessionOnly(t *testing.T) {
	f := newAPIFixture(t)
	clearBugcrowdSettings(t, f)
	t.Cleanup(func() { clearBugcrowdSettings(t, f) })

	code, body := f.do(http.MethodPut, "/api/programs/credentials", `{"platform":"bugcrowd","token":"cookie-value"}`)
	if code != http.StatusOK {
		t.Fatalf("save = %d: %s", code, body)
	}
	session, ok, err := f.pg.GetSetting(settingProgramsBugcrowdSession)
	if err != nil || !ok || session != "cookie-value" {
		t.Fatalf("stored session = (%q, %v, %v)", session, ok, err)
	}
	status := f.platformsPayload().Poll["bugcrowd"]
	if !status.Configured || status.Username != "session cookie" {
		t.Fatalf("poll status = %+v", status)
	}
}

func TestBugcrowdCredentialsAcceptAPIToken(t *testing.T) {
	f := newAPIFixture(t)
	clearBugcrowdSettings(t, f)
	t.Cleanup(func() { clearBugcrowdSettings(t, f) })

	code, body := f.do(http.MethodPut, "/api/programs/credentials",
		`{"platform":"bugcrowd","api_token":"id:secret","username":"api@example.test"}`)
	if code != http.StatusOK {
		t.Fatalf("save = %d: %s", code, body)
	}
	apiToken, ok, err := f.pg.GetSetting(settingProgramsBugcrowdAPIToken)
	if err != nil || !ok || apiToken != "Token id:secret" {
		t.Fatalf("stored api token = (%q, %v, %v)", apiToken, ok, err)
	}
	session, _, _ := f.pg.GetSetting(settingProgramsBugcrowdSession)
	if session != "" {
		t.Fatalf("api-token-only save must not create a session, got %q", session)
	}
	status := f.platformsPayload().Poll["bugcrowd"]
	if !status.Configured || status.Username != "api@example.test" {
		t.Fatalf("poll status = %+v", status)
	}

	// Re-saving with blank secret fields keeps the stored API token so the
	// operator can change the label without re-pasting the credential.
	code, body = f.do(http.MethodPut, "/api/programs/credentials",
		`{"platform":"bugcrowd","username":"renamed@example.test"}`)
	if code != http.StatusOK {
		t.Fatalf("label-only save = %d: %s", code, body)
	}
	apiToken, _, _ = f.pg.GetSetting(settingProgramsBugcrowdAPIToken)
	if apiToken != "Token id:secret" {
		t.Fatalf("label-only save lost the api token: %q", apiToken)
	}
}

func TestBugcrowdCredentialsPublicOnly(t *testing.T) {
	f := newAPIFixture(t)
	clearBugcrowdSettings(t, f)
	t.Cleanup(func() { clearBugcrowdSettings(t, f) })

	code, body := f.do(http.MethodPut, "/api/programs/credentials", `{"platform":"bugcrowd","public_only":true}`)
	if code != http.StatusOK {
		t.Fatalf("save = %d: %s", code, body)
	}
	publicOnly, _, err := f.pg.GetSetting(settingProgramsBugcrowdPublicOnly)
	if err != nil || publicOnly != "1" {
		t.Fatalf("stored public_only = (%q, %v)", publicOnly, err)
	}
	status := f.platformsPayload().Poll["bugcrowd"]
	if !status.Configured || status.Username != "public programs" {
		t.Fatalf("poll status = %+v", status)
	}
}

func TestBugcrowdCredentialsRequireSessionOrPublicOnly(t *testing.T) {
	f := newAPIFixture(t)
	clearBugcrowdSettings(t, f)

	code, body := f.do(http.MethodPut, "/api/programs/credentials", `{"platform":"bugcrowd"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("save = %d, want 400: %s", code, body)
	}
	if !strings.Contains(body, "session") || !strings.Contains(body, "public_only") {
		t.Fatalf("the error must name both choices: %s", body)
	}
}

func TestBugcrowdCredentialsRejectControlChars(t *testing.T) {
	f := newAPIFixture(t)
	clearBugcrowdSettings(t, f)
	t.Cleanup(func() { clearBugcrowdSettings(t, f) })

	code, body := f.do(http.MethodPut, "/api/programs/credentials",
		fmt.Sprintf(`{"platform":"bugcrowd","token":%q}`, "abc\r\nX: y"))
	if code != http.StatusBadRequest {
		t.Fatalf("control characters = %d, want 400: %s", code, body)
	}

	code, body = f.do(http.MethodPut, "/api/programs/credentials",
		`{"platform":"bugcrowd","token":"Cookie: _bugcrowd_session=abc"}`)
	if code != http.StatusOK {
		t.Fatalf("Cookie-prefixed token = %d: %s", code, body)
	}
	session, _, err := f.pg.GetSetting(settingProgramsBugcrowdSession)
	if err != nil || session != "_bugcrowd_session=abc" {
		t.Fatalf("stored session = (%q, %v), want the prefix stripped", session, err)
	}
}

func TestBugcrowdClearRemovesAllSettings(t *testing.T) {
	f := newAPIFixture(t)
	clearBugcrowdSettings(t, f)
	t.Cleanup(func() { clearBugcrowdSettings(t, f) })

	if code, body := f.do(http.MethodPut, "/api/programs/credentials",
		`{"platform":"bugcrowd","username":"hunter@example.test","token":"cookie-value"}`); code != http.StatusOK {
		t.Fatalf("save = %d: %s", code, body)
	}
	if code, body := f.do(http.MethodDelete, "/api/programs/credentials?platform=bugcrowd", ""); code != http.StatusOK {
		t.Fatalf("clear = %d: %s", code, body)
	}
	for _, key := range []string{
		settingProgramsBugcrowdAPIToken, settingProgramsBugcrowdSession, settingProgramsBugcrowdLabel, settingProgramsBugcrowdPublicOnly,
	} {
		if got, _, _ := f.pg.GetSetting(key); got != "" {
			t.Fatalf("%s = %q after clear, want empty", key, got)
		}
	}
	status := f.platformsPayload().Poll["bugcrowd"]
	if status.Configured || status.Username != "" {
		t.Fatalf("poll status after clear = %+v", status)
	}
}

func TestBugcrowdDisplayNameInPayload(t *testing.T) {
	f := newAPIFixture(t)
	payload := f.platformsPayload()
	found := false
	for _, platform := range payload.Platforms {
		if platform == "bugcrowd" {
			found = true
		}
	}
	if !found {
		t.Fatalf("bugcrowd missing from platforms: %v", payload.Platforms)
	}
	if got := payload.Poll["bugcrowd"].PlatformDisplayName; got != "Bugcrowd" {
		t.Fatalf("display name = %q, want Bugcrowd", got)
	}
}

func setBugcrowdExpiry(t *testing.T, f *apiFixture, at time.Time) {
	t.Helper()
	st, err := f.pg.GetProgramPollState("bugcrowd")
	if err != nil {
		t.Fatal(err)
	}
	st.CredentialExpiresAt = &at
	if err := f.pg.SaveProgramPollState(st); err != nil {
		t.Fatal(err)
	}
}

func bugcrowdExpiry(t *testing.T, f *apiFixture) *time.Time {
	t.Helper()
	st, err := f.pg.GetProgramPollState("bugcrowd")
	if err != nil {
		t.Fatal(err)
	}
	return st.CredentialExpiresAt
}

// Saving or clearing credentials must forget the old credential's expiry: it
// describes a cookie that no longer exists.
func TestBugcrowdCredentialSaveClearsStaleExpiry(t *testing.T) {
	f := newAPIFixture(t)
	clearBugcrowdSettings(t, f)
	t.Cleanup(func() { clearBugcrowdSettings(t, f) })

	setBugcrowdExpiry(t, f, time.Now().Add(time.Hour))
	if code, body := f.do(http.MethodPut, "/api/programs/credentials",
		`{"platform":"bugcrowd","token":"cookie-value"}`); code != http.StatusOK {
		t.Fatalf("save = %d: %s", code, body)
	}
	if got := bugcrowdExpiry(t, f); got != nil {
		t.Fatalf("expiry after save = %v, want nil until the next session check", got)
	}
}

func TestBugcrowdClearClearsStaleExpiry(t *testing.T) {
	f := newAPIFixture(t)
	clearBugcrowdSettings(t, f)
	t.Cleanup(func() { clearBugcrowdSettings(t, f) })

	if code, body := f.do(http.MethodPut, "/api/programs/credentials",
		`{"platform":"bugcrowd","token":"cookie-value"}`); code != http.StatusOK {
		t.Fatalf("save = %d: %s", code, body)
	}
	setBugcrowdExpiry(t, f, time.Now().Add(time.Hour))
	if code, body := f.do(http.MethodDelete, "/api/programs/credentials?platform=bugcrowd", ""); code != http.StatusOK {
		t.Fatalf("clear = %d: %s", code, body)
	}
	if got := bugcrowdExpiry(t, f); got != nil {
		t.Fatalf("expiry after clear = %v, want nil", got)
	}
}

// A bare value containing "=" is ambiguous: it could be a session value or a
// cookie header. Only the header form with the expected cookie name is accepted.
func TestBugcrowdCredentialRejectsAmbiguousCookieValue(t *testing.T) {
	f := newAPIFixture(t)
	clearBugcrowdSettings(t, f)

	code, body := f.do(http.MethodPut, "/api/programs/credentials",
		`{"platform":"bugcrowd","token":"abc=="}`)
	if code != http.StatusBadRequest {
		t.Fatalf("ambiguous token = %d, want 400: %s", code, body)
	}
	if !strings.Contains(body, "_bugcrowd_session") {
		t.Fatalf("the error must name the expected cookie: %s", body)
	}
}

// Regression guard for the review's claim that building the Programs payload
// erases the stored expiry: the payload is read-only, and this proves it stays
// read-only while the expiry itself survives.
func TestProgramsPayloadDoesNotEraseCredentialExpiry(t *testing.T) {
	f := newAPIFixture(t)
	clearBugcrowdSettings(t, f)
	t.Cleanup(func() { clearBugcrowdSettings(t, f) })

	want := time.Now().Add(6 * time.Hour).UTC().Truncate(time.Second)
	setBugcrowdExpiry(t, f, want)
	_ = f.platformsPayload()
	got := bugcrowdExpiry(t, f)
	if got == nil || !got.Equal(want) {
		t.Fatalf("expiry after reading the payload = %v, want %v", got, want)
	}
}
