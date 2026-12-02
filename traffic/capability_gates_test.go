package traffic

import (
	"context"
	"testing"
	"time"
)

func TestParseCapabilityGateBody(t *testing.T) {
	cases := []struct {
		body          string
		wantCode      string
		wantPrincipal string
	}{
		{`{"error":"registrar_only"}`, "registrar_only", ""},
		{`{"error":"no_standing"}`, "no_standing", ""},
		{`{"error":"adviser_not_accredited"}`, "adviser_not_accredited", ""},
		{`{"error":"insufficient_role","required":"org_admin"}`, "insufficient_role", "org_admin"},
		{`{"error":"feature_not_available_on_plan","required_plan":"enterprise"}`, "feature_not_available_on_plan", "enterprise"},
		{`{"error":"invalid_json"}`, "", ""},
		{`{"error":"validation_failed","field":"email"}`, "", ""},
		{`{"error":"invalid_credentials"}`, "", ""},
		{`{"error":"email_taken"}`, "", ""},
		{`{"error":"unauthorized"}`, "", ""},
		{`not json`, "", ""},
	}
	for _, c := range cases {
		code, principal := parseCapabilityGateBody([]byte(c.body))
		if code != c.wantCode || principal != c.wantPrincipal {
			t.Fatalf("parse(%s) = (%q,%q), want (%q,%q)", c.body, code, principal, c.wantCode, c.wantPrincipal)
		}
	}
}

func TestCapturedCapabilityGatesEndToEnd(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()
	tr.record(newFlow("saas.example.com", "POST", "/org/export",
		[]byte(`{"x":1}`), []byte(`{"error":"org_admin_required","required":"org_admin"}`),
		withRespType("application/json"), withStatus(403)))
	tr.record(newFlow("saas.example.com", "GET", "/login",
		nil, []byte(`{"error":"invalid_credentials"}`), withRespType("application/json"), withStatus(401)))
	tr.record(newFlow("saas.example.com", "GET", "/ok", nil, []byte(`{"ok":true}`), withRespType("application/json"), withStatus(200)))

	gates, err := tr.CapturedCapabilityGates(context.Background(), time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(gates) != 1 || gates[0].GateCode != "org_admin_required" || gates[0].Principal != "org_admin" {
		t.Fatalf("gates = %+v", gates)
	}
}

func TestParseSeededPrincipalBodies(t *testing.T) {
	ident, code := parseSeededPrincipalBodies(
		[]byte(`{"email":"alpha@example.com","password":"x"}`),
		[]byte(`{"error":"email_taken"}`))
	if ident != "alpha@example.com" || code != "email_taken" {
		t.Fatalf("parse = (%q,%q)", ident, code)
	}
	// Prose form
	ident, code = parseSeededPrincipalBodies(
		[]byte(`{"username":"admin@corp.example"}`),
		[]byte(`{"detail":"email already registered"}`))
	if ident != "admin@corp.example" || code == "" {
		t.Fatalf("prose parse = (%q,%q)", ident, code)
	}
	// Not an oracle
	if ident, _ := parseSeededPrincipalBodies([]byte(`{"email":"a@b.co"}`), []byte(`{"error":"invalid_password"}`)); ident != "" {
		t.Fatal("non-oracle response produced an identifier")
	}
}

func TestCapturedSeededPrincipalsEndToEnd(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()
	tr.record(newFlow("app.example.com", "POST", "/signup",
		[]byte(`{"email":"existing@corp.example","password":"x"}`),
		[]byte(`{"error":"email_taken"}`), withRespType("application/json"), withStatus(409)))
	tr.record(newFlow("app.example.com", "POST", "/signup",
		[]byte(`{"email":"new@corp.example","password":"x"}`),
		[]byte(`{"account":{"id":"a1"}}`), withRespType("application/json"), withStatus(201)))

	ps, err := tr.CapturedSeededPrincipals(context.Background(), time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 1 || ps[0].Identifier != "existing@corp.example" {
		t.Fatalf("principals = %+v", ps)
	}
}
