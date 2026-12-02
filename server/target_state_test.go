package server

import "testing"

// A 503 carrying the instance's own restart page is the observed signature of a state
// wipe (Tarnblisset 1980 emitted it 242 times); a plain 503 must not be mistaken for it,
// and a 410 means the instance is gone.
func TestClassifyTargetProbe(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"healthy", 200, "<title>Tarnblisset</title>", targetHealthy},
		{"redirect", 302, "", targetHealthy},
		{"restart page", 503, `<title>Your instance is still starting</title>`, targetStarting},
		{"plain 503", 503, "upstream unavailable", targetUnknown},
		{"stopped", 410, "", targetStopped},
		{"not found", 404, "", targetUnknown},
	}
	for _, c := range cases {
		got, _ := classifyTargetProbe(c.status, c.body)
		if got != c.want {
			t.Fatalf("%s: classify(%d) = %q, want %q", c.name, c.status, got, c.want)
		}
	}
}

// The identity ledger is fed from successful registration bodies; a password field or a
// body-less hook must never be recorded as an identity.
func TestIdentityCandidatesFromRegistrationBodies(t *testing.T) {
	got := identityCandidates([]byte(`{"email":"alpha@example.com","name":"Alpha Centre","password":"x"}`))
	if len(got) != 2 {
		t.Fatalf("candidates = %+v, want account + centre", got)
	}
	if got[0].Kind != "account" || got[0].Identifier != "alpha@example.com" {
		t.Fatalf("account candidate wrong: %+v", got[0])
	}
	if got[1].Kind != "centre" || got[1].Identifier != "Alpha Centre" {
		t.Fatalf("centre candidate wrong: %+v", got[1])
	}
	if out := identityCandidates([]byte("not json")); out != nil {
		t.Fatalf("non-JSON body produced identities: %+v", out)
	}
	if out := identityCandidates([]byte(`{"password":"only"}`)); len(out) != 0 {
		t.Fatalf("password-only body minted identities: %+v", out)
	}
}
