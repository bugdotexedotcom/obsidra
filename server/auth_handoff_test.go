package server

import "testing"

func TestParseCurlAuthExtractsHostAndSessionHeadersOnly(t *testing.T) {
	curl := `curl 'https://olbauth.regions.com/api/v2/profile' ` +
		`-H 'User-Agent: Mozilla/5.0' ` +
		`-H 'Accept: application/json' ` +
		`-H 'Authorization: Bearer eyJabc.def.ghi' ` +
		`-H 'X-CSRF-Token: tok12345' ` +
		`-b 'session=sess_xyz; incap_ses=abc'`

	host, hdrs := ParseCurlAuth(curl)
	if host != "olbauth.regions.com" {
		t.Fatalf("host = %q, want olbauth.regions.com", host)
	}
	if hdrs["Authorization"] != "Bearer eyJabc.def.ghi" {
		t.Fatalf("missing Authorization header: %+v", hdrs)
	}
	if hdrs["X-CSRF-Token"] != "tok12345" {
		t.Fatalf("missing X-CSRF-Token header: %+v", hdrs)
	}
	if hdrs["Cookie"] != "session=sess_xyz; incap_ses=abc" {
		t.Fatalf("missing Cookie header: %+v", hdrs)
	}
	if _, hasUA := hdrs["User-Agent"]; hasUA {
		t.Fatalf("non-auth User-Agent header should not be captured: %+v", hdrs)
	}
}
