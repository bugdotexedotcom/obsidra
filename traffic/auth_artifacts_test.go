package traffic

import (
	"encoding/base64"
	"testing"
)

func TestExtractAuthArtifactFromExchange(t *testing.T) {
	// Fake unsigned JWT with email + role claims.
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"usr_123","email":"alice@probe.test","role":"member"}`))
	jwt := hdr + "." + pay + ".sig"

	reqHead := "GET /v1/me HTTP/1.1\r\nHost: api.target.test\r\nAuthorization: Bearer " + jwt + "\r\n"
	respBody := []byte(`{"account":{"id":"acct_0ee83932","email":"alice@probe.test"},"coverage_agreement":"AGR-d54f72a71b8a","round":"round_c8fec161"}`)

	art := ExtractAuthArtifactFromExchange("api.target.test", "ex-1", "GET", "/v1/me", 200, reqHead, respBody)
	if art == nil {
		t.Fatal("expected non-nil CapturedAuthArtifact")
	}
	if art.AuthScheme != "bearer" || len(art.AuthFingerprint) != 12 {
		t.Fatalf("unexpected auth scheme/fp: scheme=%q fp=%q", art.AuthScheme, art.AuthFingerprint)
	}
	if art.PrincipalLabel != "alice@probe.test" || art.RoleLabel != "member" {
		t.Fatalf("unexpected principal/role: label=%q role=%q", art.PrincipalLabel, art.RoleLabel)
	}
	found := map[string]string{}
	for _, ref := range art.ObservedIDs {
		found[ref.ObjectType] = ref.Identifier
	}
	if found["account"] != "acct_0ee83932" || found["agreement"] != "AGR-d54f72a71b8a" || found["round"] != "round_c8fec161" {
		t.Fatalf("missing expected observed IDs: %+v", art.ObservedIDs)
	}
}
