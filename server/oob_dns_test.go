package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// oobTokenFromQName: the token's position is decided by payload syntax, so every label is
// checked; a malformed or absent token must yield "" rather than a false match.
func TestOOBTokenFromQName(t *testing.T) {
	tok := strings.Repeat("ab", 16) // 32 hex chars
	cases := map[string]string{
		tok + ".collab.example.":                  tok,
		"probe." + tok + ".collab.example.":       tok,
		"_" + tok + ".collab.example.":            tok,
		strings.ToUpper(tok) + ".COLLAB.example.": tok,
		"collab.example.":                         "",
		strings.Repeat("ab", 15) + ".x.":          "",
		strings.Repeat("zz", 16) + ".x.":          "",
		"":                                        "",
	}
	for qname, want := range cases {
		if got := oobTokenFromQName(qname); got != want {
			t.Errorf("oobTokenFromQName(%q) = %q, want %q", qname, got, want)
		}
	}
}

// A DNS query carrying a live token is proof the target resolved the name: it must answer
// with the collaborator address AND record an oob_hits row a finding can cite.
func TestOOBDNSRecordsAQueryAgainstItsToken(t *testing.T) {
	e := newInsightEnv(t)
	task, err := e.pg.CreateTask("oob dns", "prove a blind ssrf over dns", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := e.pg.NewOOBToken(t.Context(), task.ID, "dns exfil probe", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.StartOOBDNS("127.0.0.1:0"); err != nil {
		t.Fatalf("StartOOBDNS: %v", err)
	}
	t.Cleanup(e.s.StopOOBDNS)
	enabled, addr := e.s.OOBDNSStatus()
	if !enabled || addr == "" {
		t.Fatalf("resolver not reported as running: enabled=%v addr=%q", enabled, addr)
	}

	resp := exchangeDNS(t, "udp", tok.Token+".collab.example.", dns.TypeA, addr)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answers = %v, want one A record", resp.Answer)
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok || a.A.String() != oobDNSAnswer {
		t.Fatalf("answer = %v, want A %s", resp.Answer[0], oobDNSAnswer)
	}

	hits, err := e.pg.ListOOBHits(t.Context(), task.ID, tok.Token, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 {
		t.Fatalf("hits = %d, want 1", len(hits))
	}
	h := hits[0]
	if h.Proto != "dns" {
		t.Errorf("proto = %q, want dns", h.Proto)
	}
	if h.Host != tok.Token+".collab.example" {
		t.Errorf("host = %q, want the queried name", h.Host)
	}
	if h.RemoteAddr != "127.0.0.1" {
		t.Errorf("remote_addr = %q, want the resolving address", h.RemoteAddr)
	}
	if !strings.Contains(h.Body, "qtype=A") {
		t.Errorf("body = %q, want the record type the target asked for", h.Body)
	}
}

// A payload that prefixes the token (SMB UNC paths, some XXE DTD forms) must still be
// attributed to the token, not ignored.
func TestOOBDNSRecordsAnEmbeddedToken(t *testing.T) {
	e := newInsightEnv(t)
	task, err := e.pg.CreateTask("oob dns embedded", "unc path probe", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := e.pg.NewOOBToken(t.Context(), task.ID, "unc", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.StartOOBDNS("127.0.0.1:0"); err != nil {
		t.Fatalf("StartOOBDNS: %v", err)
	}
	t.Cleanup(e.s.StopOOBDNS)
	_, addr := e.s.OOBDNSStatus()

	exchangeDNS(t, "udp", "share."+tok.Token+".collab.example.", dns.TypeA, addr)
	hits, err := e.pg.ListOOBHits(t.Context(), task.ID, tok.Token, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || !strings.Contains(hits[0].Host, tok.Token) {
		t.Fatalf("embedded token not recorded: hits=%+v", hits)
	}
}

// An unknown or expired token is answered exactly like a name that does not exist, and
// writes nothing: the resolver must not become a token oracle.
func TestOOBDNSUnknownTokenWritesNothing(t *testing.T) {
	e := newInsightEnv(t)
	task, err := e.pg.CreateTask("oob dns unknown", "nothing should be filed", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.StartOOBDNS("127.0.0.1:0"); err != nil {
		t.Fatalf("StartOOBDNS: %v", err)
	}
	t.Cleanup(e.s.StopOOBDNS)
	_, addr := e.s.OOBDNSStatus()

	resp := exchangeDNS(t, "udp", strings.Repeat("cd", 16)+".collab.example.", dns.TypeA, addr)
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %s, want NXDOMAIN for an unknown token", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 0 {
		t.Fatalf("answers = %v, want none for an unknown token", resp.Answer)
	}
	hits, err := e.pg.ListOOBHits(t.Context(), task.ID, "", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 0 {
		t.Fatalf("unknown token filed %d hits, want 0", len(hits))
	}
}

// A target that falls back to TCP after a truncated UDP reply must still be heard, and an
// AAAA query must get an answer instead of silence.
func TestOOBDNSAnswersOverTCPAndAAAA(t *testing.T) {
	e := newInsightEnv(t)
	task, err := e.pg.CreateTask("oob dns transports", "tcp and aaaa", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := e.pg.NewOOBToken(t.Context(), task.ID, "transports", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.StartOOBDNS("127.0.0.1:0"); err != nil {
		t.Fatalf("StartOOBDNS: %v", err)
	}
	t.Cleanup(e.s.StopOOBDNS)
	_, addr := e.s.OOBDNSStatus()

	tcpResp := exchangeDNS(t, "tcp", tok.Token+".collab.example.", dns.TypeA, addr)
	if len(tcpResp.Answer) != 1 {
		t.Fatalf("tcp answers = %v, want one A record", tcpResp.Answer)
	}
	aaaa := exchangeDNS(t, "udp", tok.Token+".collab.example.", dns.TypeAAAA, addr)
	if len(aaaa.Answer) != 1 {
		t.Fatalf("aaaa answers = %v, want one AAAA record", aaaa.Answer)
	}
	if got, ok := aaaa.Answer[0].(*dns.AAAA); !ok || got.AAAA.String() != "::1" {
		t.Fatalf("aaaa answer = %v, want ::1", aaaa.Answer[0])
	}
	hits, err := e.pg.ListOOBHits(t.Context(), task.ID, tok.Token, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("hits = %d, want 2 (tcp + aaaa)", len(hits))
	}
}

// exchangeDNS asks one question and returns the reply.
func exchangeDNS(t *testing.T, network, name string, qtype uint16, addr string) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = false
	c := &dns.Client{Net: network, Timeout: 5 * time.Second}
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("dns exchange over %s to %s: %v", network, addr, err)
	}
	if resp == nil {
		t.Fatalf("dns exchange over %s returned no message", network)
	}
	return resp
}

// The listener binds UDP and TCP on the SAME port: an operator points one NS record at it,
// so a port mismatch would silently lose every TCP fallback.
func TestOOBDNSBindsBothTransportsOnOnePort(t *testing.T) {
	e := newInsightEnv(t)
	if err := e.s.StartOOBDNS("127.0.0.1:0"); err != nil {
		t.Fatalf("StartOOBDNS: %v", err)
	}
	t.Cleanup(e.s.StopOOBDNS)
	enabled, addr := e.s.OOBDNSStatus()
	if !enabled {
		t.Fatal("resolver not running")
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		t.Fatalf("reported address %q is not host:port: %v", addr, err)
	}
	// Starting twice must be refused rather than leak a second listener.
	if err := e.s.StartOOBDNS("127.0.0.1:0"); err == nil {
		t.Fatal("a second StartOOBDNS succeeded; two listeners would answer the same names")
	}
	e.s.StopOOBDNS()
	if enabled, _ := e.s.OOBDNSStatus(); enabled {
		t.Fatal("StopOOBDNS left the resolver running")
	}
}

// The settings API is how an operator turns the DNS collaborator on: a page edit must
// bind now, persist, survive a restart, and turn off cleanly again.
func TestOOBDNSSettingsRoundTrip(t *testing.T) {
	e := newInsightEnv(t)
	e.s.registerOOB(e.mux)
	t.Cleanup(e.s.StopOOBDNS)
	if err := e.pg.SetSetting(settingOOBPublicURL, "https://collab.example"); err != nil {
		t.Fatal(err)
	}

	get := func() map[string]any {
		rec := httptest.NewRecorder()
		e.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/settings/oob", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET oob settings = %d (%s)", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode settings: %v", err)
		}
		return out
	}
	put := func(body string) (int, map[string]any) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/api/settings/oob", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		e.mux.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// Turning it on: bound, reported, and the DNS zone/name hint line up with public_url.
	code, body := put(`{"public_url":"https://collab.example","dns_addr":"127.0.0.1:0"}`)
	if code != http.StatusOK {
		t.Fatalf("PUT dns_addr = %d (%v)", code, body)
	}
	dns, _ := body["dns"].(map[string]any)
	if dns["enabled"] != true {
		t.Fatalf("dns not enabled after a successful bind: %v", dns)
	}
	if zone, _ := dns["zone"].(string); zone != "collab.example" {
		t.Fatalf("dns zone = %q, want collab.example", zone)
	}
	if hint, _ := dns["name_hint"].(string); hint != "<token>.collab.example" {
		t.Fatalf("dns name hint = %q", hint)
	}
	// Ready is what the model-facing guidance keys off: listener up AND the zone known.
	if dns["ready"] != true {
		t.Fatalf("dns not reported ready with a listener and a public url: %v", dns)
	}
	if enabled, _ := e.s.OOBDNSStatus(); !enabled {
		t.Fatal("resolver not running after the settings PUT")
	}

	// Persisted: a restart that passes no flag picks the setting up again.
	e.s.StopOOBDNS()
	if enabled, _ := e.s.OOBDNSStatus(); enabled {
		t.Fatal("resolver still running after StopOOBDNS")
	}
	if err := e.s.StartConfiguredOOBDNS(""); err != nil {
		t.Fatalf("StartConfiguredOOBDNS with a persisted setting: %v", err)
	}
	if enabled, _ := e.s.OOBDNSStatus(); !enabled {
		t.Fatal("the persisted dns_addr did not start the resolver on boot")
	}

	// A dns-only update must not touch public_url: the two settings are independent now.
	code, body = put(`{"dns_addr":""}`)
	if code != http.StatusOK {
		t.Fatalf("PUT dns_addr only = %d (%v)", code, body)
	}
	if got, _ := body["public_url"].(string); got != "https://collab.example" {
		t.Fatalf("a dns-only update changed public_url to %q", got)
	}

	// Turning it off: explicit empty address stops the listener and persists the off state.
	code, body = put(`{"public_url":"https://collab.example","dns_addr":""}`)
	if code != http.StatusOK {
		t.Fatalf("PUT dns_addr empty = %d (%v)", code, body)
	}
	dns, _ = body["dns"].(map[string]any)
	if dns["enabled"] != false {
		t.Fatalf("dns still enabled after turning it off: %v", dns)
	}
	if err := e.s.StartConfiguredOOBDNS(""); err != nil {
		t.Fatalf("StartConfiguredOOBDNS after off: %v", err)
	}
	if enabled, _ := e.s.OOBDNSStatus(); enabled {
		t.Fatal("a cleared dns_addr still started the resolver")
	}

	// GET reflects both the setting and the public URL without binding anything.
	settings := get()
	dns, _ = settings["dns"].(map[string]any)
	if dns["enabled"] != false || dns["public_url"] != "https://collab.example" {
		t.Fatalf("GET dns settings = %v", dns)
	}
}

// A bad address must be refused with an actionable error and must not kill a listener that
// was already working: a typo is not a reason to lose the collaborator.
func TestOOBDNSSettingsRejectsABadAddress(t *testing.T) {
	e := newInsightEnv(t)
	e.s.registerOOB(e.mux)
	t.Cleanup(e.s.StopOOBDNS)
	if err := e.s.StartOOBDNS("127.0.0.1:0"); err != nil {
		t.Fatalf("StartOOBDNS: %v", err)
	}
	_, before := e.s.OOBDNSStatus()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/settings/oob", strings.NewReader(`{"dns_addr":"256.0.0.1:70000"}`))
	req.Header.Set("Content-Type", "application/json")
	e.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT with an unbindable address = %d, want 400 (body %s)", rec.Code, rec.Body.String())
	}
	if enabled, _ := e.s.OOBDNSStatus(); !enabled {
		t.Fatal("the previous resolver was not restored after a failed change")
	}
	_, afterAddr := e.s.OOBDNSStatus()
	if afterAddr != before {
		t.Fatalf("listener moved from %q to %q after a failed change", before, afterAddr)
	}
}

// The DNS zone is a hostname, never a host:port. An HTTP host hint keeps the port for
// payloads that need it, and using it as the zone produced "127.0.0.1:8787", a suffix no
// resolver ever queries.
func TestOOBDNSZoneIsAHostname(t *testing.T) {
	e := newInsightEnv(t)
	cases := map[string]string{
		"http://collab.example.com":             "collab.example.com",
		"http://collab.example.com:8787":        "collab.example.com",
		"https://COLLAB.Example.com:8443/base/": "collab.example.com",
		"http://127.0.0.1:8787":                 "127.0.0.1",
		"":                                      "",
	}
	for publicURL, want := range cases {
		if err := e.pg.SetSetting(settingOOBPublicURL, publicURL); err != nil {
			t.Fatal(err)
		}
		if got := e.s.oobDNSZone(); got != want {
			t.Errorf("oobDNSZone(%q) = %q, want %q", publicURL, got, want)
		}
	}
}
