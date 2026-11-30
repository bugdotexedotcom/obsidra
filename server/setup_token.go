package server

import (
	"crypto/rand"
	"crypto/subtle"
	"log"
	"net/http"
	"strings"
)

// First-run setup guard. /api/auth/init is unauthenticated by design (there is no
// password yet), so an instance exposed before setup would let anyone claim the
// admin account. A token minted at startup and logged once is required from any
// non-loopback caller; a local operator skips it.

const setupTokenHeader = "X-Obsidra-Setup-Token"

// initSetupToken mints and logs the setup token while the admin password is unset.
func (s *Server) initSetupToken() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	existing, ok, err := s.m.pg.GetSetting(authPassKey)
	if err != nil || (ok && existing != "") {
		return
	}
	s.setupToken = randomSetupToken(24)
	log.Printf("[auth] admin password is not set; setup token: %s", s.setupToken)
}

func randomSetupToken(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	out := make([]byte, n)
	for i, b := range buf {
		out[i] = keyChars[int(b)%len(keyChars)]
	}
	return string(out)
}

// setupAuthorized reports whether this request may set the first password.
// Loopback callers are trusted (a local operator), everyone else must present the
// token from the server log.
func setupAuthorized(r *http.Request, token string) bool {
	if ip := loginIP(r); ip == "127.0.0.1" || ip == "::1" {
		return true
	}
	got := strings.TrimSpace(r.Header.Get(setupTokenHeader))
	if token == "" || got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}
