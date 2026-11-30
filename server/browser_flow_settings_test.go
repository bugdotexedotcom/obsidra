package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"obsidra/browser"
)

// The owner ruling makes the identity/SSO host list and the OOB collaborator host
// set-once DEPLOYMENT settings: redirects to them are followed and observed but
// never promoted into task scope. The read side existed; nothing could write them
// except raw SQL, so an operator could not declare an identity provider at all and
// every legitimate SSO redirect was refused as out of scope (review findings
// p3-policy-05 and wiring-07).

func settingsTestServer(t *testing.T) *Server {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return &Server{m: m}
}

// putSettingsJSON drives the real handler and returns its status code.
func putSettingsJSON(t *testing.T, s *Server, body string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.putSettings(rec, req)
	return rec.Code
}

func getSettingsJSON(t *testing.T, s *Server) map[string]any {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	rec := httptest.NewRecorder()
	s.getSettings(rec, req)
	out := map[string]any{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode settings: %v (%s)", err, rec.Body.String())
	}
	return out
}

func TestSettingsWriteTheGlobalBrowserFlowLists(t *testing.T) {
	s := settingsTestServer(t)

	if code := putSettingsJSON(t, s, `{"browser_flow_hosts":"IdP.Example.com, login.example.net","browser_collaborator_host":"oob.example.org"}`); code != http.StatusOK {
		t.Fatalf("PUT settings = %d, want 200", code)
	}

	payload := getSettingsJSON(t, s)
	if got, _ := payload["browser_flow_hosts"].(string); got != "idp.example.com,login.example.net" {
		t.Fatalf("flow hosts = %q, want the normalised list", got)
	}
	if got, _ := payload["browser_collaborator_host"].(string); got != "oob.example.org" {
		t.Fatalf("collaborator host = %q", got)
	}

	// The gate must actually see them: that is the point of declaring a provider.
	settings, err := kvFlowSettings{pg: s.m.pg}.FlowSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(settings.FlowHosts) != 2 || settings.FlowHosts[0] != "idp.example.com" {
		t.Fatalf("flow settings read back = %+v", settings.FlowHosts)
	}
	if settings.CollaboratorHost != "oob.example.org" {
		t.Fatalf("collaborator host read back = %q", settings.CollaboratorHost)
	}
}

func TestSettingsRejectUnusableFlowHostEntries(t *testing.T) {
	s := settingsTestServer(t)
	before, _ := getSettingsJSON(t, s)["browser_flow_hosts"].(string)
	cases := []struct{ name, body string }{
		{"a URL is not a host", `{"browser_flow_hosts":"https://idp.example.com/sso"}`},
		{"a host:port is not a bare host", `{"browser_flow_hosts":"idp.example.com:8443"}`},
		{"a wildcard is not a host", `{"browser_flow_hosts":"*.example.com"}`},
		{"one collaborator host only", `{"browser_collaborator_host":"a.example.com,b.example.com"}`},
		{"collaborator must be a bare host", `{"browser_collaborator_host":"https://oob.example.org"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if code := putSettingsJSON(t, s, tc.body); code != http.StatusBadRequest {
				t.Fatalf("PUT %s = %d, want 400: a dropped entry would leave the operator believing it is declared", tc.body, code)
			}
		})
	}
	// Nothing above may have been stored. The settings are global and shared with
	// every other test in this package, so the assertion is "unchanged", not
	// "empty".
	if got, _ := getSettingsJSON(t, s)["browser_flow_hosts"].(string); got != before {
		t.Fatalf("a rejected write changed the stored list from %q to %q", before, got)
	}
}

func TestSettingsClearTheFlowLists(t *testing.T) {
	s := settingsTestServer(t)
	if code := putSettingsJSON(t, s, `{"browser_flow_hosts":"idp.example.com","browser_collaborator_host":"oob.example.org"}`); code != http.StatusOK {
		t.Fatalf("seed = %d", code)
	}
	if code := putSettingsJSON(t, s, `{"browser_flow_hosts":"","browser_collaborator_host":""}`); code != http.StatusOK {
		t.Fatalf("clear = %d", code)
	}
	payload := getSettingsJSON(t, s)
	if got, _ := payload["browser_flow_hosts"].(string); got != "" {
		t.Fatalf("flow hosts after clear = %q", got)
	}
	if got, _ := payload["browser_collaborator_host"].(string); got != "" {
		t.Fatalf("collaborator after clear = %q", got)
	}
	// A cleared declaration means undeclared: no flow host is allowed.
	settings, err := kvFlowSettings{pg: s.m.pg}.FlowSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(settings.FlowHosts) != 0 || settings.CollaboratorHost != "" {
		t.Fatalf("cleared settings still declare %+v", settings)
	}
	var _ = browser.FlowSettings{}
}
