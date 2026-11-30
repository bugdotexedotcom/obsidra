package server

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"obsidra/db"
)

// Out-of-band callback capture.
//
// A blind SSRF, XXE or RCE is proven by the target calling back, not by the response. An
// agent mints a token per attempt (oob_create), embeds the URL in a payload, and then
// reads whatever arrived (oob_hits). The endpoint below is the other half: it is public
// because the caller is a third-party system and will never hold a session, and a hit is
// filed only against the (unguessable) token's own task.

const (
	// oobCallbackPrefix is the public path prefix, kept short because it may travel in a
	// payload that a target truncates.
	oobCallbackPrefix = "/oob/"
	// oobMaxBody bounds what a callback can write to the database.
	oobMaxBody = 64 << 10
	// settingOOBPublicURL is the deployment's externally reachable base URL (e.g.
	// https://collab.example.com). Without it the tools can mint tokens but cannot tell
	// the model what URL to embed, so they explain how to set it instead.
	settingOOBPublicURL = "oob_public_url"
)

// registerOOB wires the authenticated agent/admin endpoints. The public callback is NOT
// here: the API mux is mounted only under /api/, so a callback path registered on it is
// never reached (the embedded SPA answers /oob/ with HTML and the hit is silently lost).
// The callback is mounted on the root mux instead - see oobCallbackHandler and Handler().
func (s *Server) registerOOB(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/tasks/{id}/oob/token", s.oobCreateToken)
	mux.HandleFunc("GET /api/tasks/{id}/oob/hits", s.oobListHits)
	mux.HandleFunc("GET /api/settings/oob", s.oobSettingsGet)
	mux.HandleFunc("PUT /api/settings/oob", s.oobSettingsPut)
}

// oobCallbackHandler returns the public callback handler, served outside the /api/ mount.
// Two patterns because a payload usually appends its own path
// (http://collab/<token>/probe): a single-segment pattern would let those fall through to
// the SPA handler, which answers 200 without recording anything - a false negative that
// looks exactly like a successful callback.
func (s *Server) oobCallbackHandler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc(oobCallbackPrefix+"{token}", s.oobCallback)
	m.HandleFunc(oobCallbackPrefix+"{token}/", s.oobCallback)
	return m
}

// oobCallback records one callback. Unknown and expired tokens get the same 404, so the
// endpoint cannot be used to discover live tokens.
func (s *Server) oobCallback(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	token := strings.TrimSpace(r.PathValue("token"))
	// Some payloads append a path suffix (http://collab/x/<token>/probe); the first
	// segment is the token, the rest is the probe path.
	if i := strings.IndexByte(token, '/'); i >= 0 {
		token = token[:i]
	}
	if token == "" {
		http.NotFound(w, r)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, oobMaxBody))
	headers := map[string]string{}
	for k, v := range r.Header {
		if len(v) > 0 {
			headers[k] = strings.Join(v, ", ")
		}
	}
	host := headers["Host"]
	if host == "" {
		host = r.Host
	}
	remote := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		remote = h
	}
	hit, err := pg.RecordOOBHit(r.Context(), token, db.OOBHit{
		Proto: "http", Method: r.Method, Host: host, Path: r.URL.Path,
		RemoteAddr: remote, UserAgent: r.UserAgent(), Headers: headers, Body: string(body),
	})
	if errors.Is(err, db.ErrOOBTokenUnknown) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	// Echo the id back: a target that reflects the body makes the proof visible in its
	// own response, which is often the only confirmation a blind-injection test gets.
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "oob:"+token[:8]+"\n")
	_ = hit
}

// oobCreateToken mints a callback token for a task and returns the URL to embed.
func (s *Server) oobCreateToken(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	taskID, err := parseTaskID(r.PathValue("id"))
	if err != nil {
		writeErr(w, 400, "invalid task id")
		return
	}
	var req struct {
		Purpose string `json:"purpose"`
		TTLMin  int    `json:"ttl_minutes"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
	ttl := 0
	if req.TTLMin > 0 {
		ttl = req.TTLMin
	}
	var ttlDur time.Duration
	if ttl > 0 {
		ttlDur = time.Duration(ttl) * time.Minute
	}
	tok, err := pg.NewOOBToken(r.Context(), taskID, strings.TrimSpace(req.Purpose), ttlDur)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	base := s.oobPublicURL()
	writeJSON(w, 200, map[string]any{
		"token":      tok.Token,
		"purpose":    tok.Purpose,
		"expires_at": tok.ExpiresAt,
		"url":        base + oobCallbackPrefix + tok.Token,
		"public_url": base,
		"configured": base != "",
		"host_hint":  oobHostHint(base),
		"dns":        s.oobDNSSettingsView(),
		"next_step":  "embed the url in the payload; then call oob_hits to see the callback",
	})
}

// oobListHits returns a task's callbacks, newest first.
func (s *Server) oobListHits(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	taskID, err := parseTaskID(r.PathValue("id"))
	if err != nil {
		writeErr(w, 400, "invalid task id")
		return
	}
	q := r.URL.Query()
	afterID := int64(atoiDefault(q.Get("after_id"), 0))
	limit := atoiDefault(q.Get("limit"), 50)
	hits, err := pg.ListOOBHits(r.Context(), taskID, strings.TrimSpace(q.Get("token")), afterID, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"hits": hits, "count": len(hits)})
}

// oobSettingsGet exposes the deployment's callback base URL.
func (s *Server) oobSettingsGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"public_url": s.oobPublicURL(), "dns": s.oobDNSSettingsView()})
}

// oobSettingsPut sets the deployment's externally reachable callback base URL.
func (s *Server) oobSettingsPut(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	// Both fields are pointers: the page now updates two independent settings, and a
	// request that mentions only dns_addr must not wipe public_url (the old single-field
	// handler wrote the zero value, so a partial update silently cleared the other one).
	var req struct {
		PublicURL *string `json:"public_url"`
		DNSAddr   *string `json:"dns_addr"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if req.PublicURL != nil {
		raw := strings.TrimSpace(*req.PublicURL)
		if raw != "" && !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
			writeErr(w, 400, "public_url must start with http:// or https://")
			return
		}
		if err := pg.SetSetting(settingOOBPublicURL, strings.TrimRight(raw, "/")); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.DNSAddr != nil {
		if _, err := s.applyOOBDNSSetting(*req.DNSAddr); err != nil {
			writeErr(w, 400, "dns_addr: "+err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"public_url": s.oobPublicURL(), "dns": s.oobDNSSettingsView()})
}

// oobPublicURL returns the configured callback base URL, or "" when unset.
func (s *Server) oobPublicURL() string {
	pg := s.programsDB()
	if pg == nil {
		return ""
	}
	v, _, err := pg.GetSetting(settingOOBPublicURL)
	if err != nil {
		return ""
	}
	return strings.TrimRight(strings.TrimSpace(v), "/")
}

// oobHostHint renders the hostname part of the callback URL, which is what a DNS-only
// payload needs (a token subdomain in front of it).
func oobHostHint(base string) string {
	if base == "" {
		return ""
	}
	scheme := "https://"
	if strings.HasPrefix(base, "http://") {
		scheme = "http://"
	}
	return strings.TrimSuffix(strings.TrimPrefix(base, scheme), "/")
}
