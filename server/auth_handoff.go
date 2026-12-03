package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// AuthHandoffRequest lets an operator inject a live authenticated session
// (e.g. after completing SSO / MFA / Cloudflare Turnstile / Imperva Reese84 in
// a real browser) into a task's test_principals and exploration graph.
type AuthHandoffRequest struct {
	Host        string            `json:"host"`
	RoleLabel   string            `json:"role_label"`
	TenantLabel string            `json:"tenant_label"`
	Headers     map[string]string `json:"headers"`
	Curl        string            `json:"curl"`
}

var (
	curlURLRe    = regexp.MustCompile(`['"]?(https?://[^'"\s]+)['"]?`)
	curlHeaderRe = regexp.MustCompile(`(?:-H|--header)\s+(?:'([^']+)'|"([^"]+)")`)
	curlCookieRe = regexp.MustCompile(`(?:-b|--cookie)\s+(?:'([^']+)'|"([^"]+)")`)
)

// ParseCurlAuth extracts target host and auth/session headers (Cookie,
// Authorization, X-CSRF*, X-API-Key, X-Auth*, X-Session*) from a browser
// "Copy as cURL" snippet.
func ParseCurlAuth(rawCurl string) (host string, headers map[string]string) {
	headers = map[string]string{}
	if m := curlURLRe.FindStringSubmatch(rawCurl); m != nil {
		if u, err := url.Parse(m[1]); err == nil {
			host = strings.ToLower(strings.TrimSpace(u.Hostname()))
		}
	}
	for _, m := range curlHeaderRe.FindAllStringSubmatch(rawCurl, 60) {
		rawHdr := m[1]
		if rawHdr == "" {
			rawHdr = m[2]
		}
		k, v, ok := strings.Cut(rawHdr, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" || v == "" {
			continue
		}
		if isAuthHandoffHeader(k) {
			headers[k] = v
		}
	}
	for _, m := range curlCookieRe.FindAllStringSubmatch(rawCurl, 5) {
		val := m[1]
		if val == "" {
			val = m[2]
		}
		val = strings.TrimSpace(val)
		if val != "" {
			headers["Cookie"] = val
		}
	}
	return host, headers
}

func isAuthHandoffHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "cookie", "authorization", "x-csrf-token", "x-xsrf-token",
		"x-api-key", "x-auth-token", "x-session-token", "x-access-token":
		return true
	}
	return strings.HasPrefix(lower, "x-auth-") ||
		strings.HasPrefix(lower, "x-csrf") ||
		strings.HasPrefix(lower, "x-tenant") ||
		strings.HasPrefix(lower, "x-org")
}

// POST /api/tasks/{id}/auth-handoff — Operator Auth Handoff for SSO/MFA/WAF targets.
func (s *Server) taskAuthHandoff(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	var req AuthHandoffRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON body")
		return
	}
	headers := map[string]string{}
	for k, v := range req.Headers {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	host := strings.ToLower(strings.TrimSpace(req.Host))
	if strings.TrimSpace(req.Curl) != "" {
		chost, chdrs := ParseCurlAuth(req.Curl)
		if host == "" {
			host = chost
		}
		for k, v := range chdrs {
			if _, exists := headers[k]; !exists {
				headers[k] = v
			}
		}
	}
	if host == "" {
		writeErr(w, 400, "host is required (either directly or inside curl URL)")
		return
	}
	if len(headers) == 0 {
		writeErr(w, 400, "at least one auth/session header (Cookie, Authorization, etc.) is required")
		return
	}
	role := strings.TrimSpace(req.RoleLabel)
	if role == "" {
		role = "member"
	}
	tenant := strings.TrimSpace(req.TenantLabel)
	if tenant == "" {
		tenant = "operator_handoff_" + host
	}
	rank := 25
	switch strings.ToLower(role) {
	case "admin", "owner", "superadmin":
		rank = 90
	case "staff", "officer", "operator", "dispatcher":
		rank = 60
	}

	// Deterministic fingerprint from sorted header keys+values (raw secret stays inside auth_headers JSONB).
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	h.Write([]byte(host + "|" + role + "|" + tenant))
	for _, k := range keys {
		h.Write([]byte("|" + strings.ToLower(k) + "=" + headers[k]))
	}
	fp := "handoff_" + hex.EncodeToString(h.Sum(nil)[:6])

	authJSON, _ := json.Marshal(headers)
	var principalID int64
	err = s.m.pg.QueryRowContext(r.Context(), `
INSERT INTO test_principals (task_id, vault_account_id, role_label, tenant_label, privilege_rank, auth_headers, session_status, last_verified_at)
VALUES ($1, $2, $3, $4, $5, $6::jsonb, 'active', now())
ON CONFLICT (task_id, tenant_label, role_label, vault_account_id)
DO UPDATE SET auth_headers = EXCLUDED.auth_headers, session_status = 'active', last_verified_at = now()
RETURNING id`,
		taskID, fp, role, tenant, rank, string(authJSON),
	).Scan(&principalID)
	if err != nil {
		writeErr(w, 500, "failed to store operator auth handoff: "+err.Error())
		return
	}

	// Notify the task's exploration graph (without echoing raw credentials!).
	var expID int64
	if s.m.pg.QueryRowContext(r.Context(), `SELECT COALESCE(exploration_id,0) FROM tasks WHERE id=$1`, taskID).Scan(&expID) == nil && expID > 0 {
		hintText := fmt.Sprintf(
			"Operator auth handoff active for %s (principal_id=%d, role=%s, tenant=%s, headers=[%s]). Use this verified authenticated session for protected routes & cross-account BOLA/BFLA instead of fighting SSO/MFA/WAF login walls.",
			host, principalID, role, tenant, strings.Join(keys, ", "),
		)
		_, _ = s.m.pg.Exploration(expID).AddNode("hint", map[string]any{
			"text":         hintText,
			"dedup_key":    "auth_handoff|" + fp,
			"principal_id": principalID,
			"host":         host,
			"role":         role,
		}, 0, "active", "operator", nil)
	}

	writeJSON(w, 200, map[string]any{
		"ok":           true,
		"task_id":      taskID,
		"principal_id": principalID,
		"host":         host,
		"role_label":   role,
		"tenant_label": tenant,
		"header_names": keys,
		"fingerprint":  fp,
	})
}
