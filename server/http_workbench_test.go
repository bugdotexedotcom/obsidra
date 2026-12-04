package server

import (
	"strings"
	"testing"
)

func TestHTTPWorkbenchSessionRedactionAndRingIsolation(t *testing.T) {
	st := newHTTPWorkbenchStore()
	summary := st.setSession(10, "user_a", map[string]string{
		"X-API-Key": "secret-key-999",
		"Origin":    "https://app.example.com",
	}, "jwt_secret_token_abc", "https://app.example.com", map[string]string{"sid": "cookie_val"}, false)

	hdrs, _ := summary["headers"].(map[string]string)
	if strings.Contains(hdrs["Authorization"], "jwt_secret_token_abc") || strings.Contains(hdrs["X-API-Key"], "secret-key-999") {
		t.Fatalf("session summary leaked credentials: %+v", hdrs)
	}
	if hdrs["Origin"] != "https://app.example.com" {
		t.Fatalf("non-secret Origin header should remain readable: %+v", hdrs)
	}

	// Record response for task 10 and verify task 11 cannot read it.
	id := st.recordResponse(&recordedHTTPResponse{TaskID: 10, Session: "user_a", Status: 200, Body: `{"id":1}`, SHA256: "aaa"})
	if st.lookupResponse(10, id) == nil {
		t.Fatalf("task 10 could not look up its own %s", id)
	}
	if st.lookupResponse(11, id) != nil {
		t.Fatalf("task 11 leaked task 10 response %s", id)
	}
}

func TestStructuredResponseDiffDetectsBOLAAndAuthzDenial(t *testing.T) {
	// Case 1: Identical 200 across two different sessions -> BOLA alert
	owner := &recordedHTTPResponse{
		ID: "hr-1", Session: "user_a", Status: 200, BodyBytes: 64, SHA256: "samehash",
		Headers: map[string]string{"Content-Type": "application/json", "Date": "Fri, 04 Dec 2026 10:00:00 GMT"},
		Body:    `{"user_id":101,"email":"victim@corp.test","balance":9500}`,
	}
	crossBOLA := &recordedHTTPResponse{
		ID: "hr-2", Session: "user_b", Status: 200, BodyBytes: 64, SHA256: "samehash",
		Headers: map[string]string{"Content-Type": "application/json", "Date": "Fri, 04 Dec 2026 10:00:05 GMT"},
		Body:    `{"user_id":101,"email":"victim@corp.test","balance":9500}`,
	}
	diff1 := computeStructuredResponseDiff(owner, crossBOLA)
	if diff1["authz_signal"] != "IDENTICAL_2XX_ACROSS_DIFFERENT_SESSIONS_CHECK_BOLA" {
		t.Fatalf("expected BOLA identical-2xx signal, got %+v", diff1)
	}
	if hdrDiffs, _ := diff1["header_diffs"].(map[string]map[string]string); len(hdrDiffs) != 0 {
		t.Fatalf("volatile Date header should be ignored, got %+v", hdrDiffs)
	}

	// Case 2: Both 200 with identical JSON schema and different user fields
	otherObj := &recordedHTTPResponse{
		ID: "hr-3", Session: "user_b", Status: 200, BodyBytes: 66, SHA256: "diffhash",
		Body: `{"user_id":202,"email":"attacker@corp.test","balance":10}`,
	}
	diff2 := computeStructuredResponseDiff(owner, otherObj)
	if diff2["authz_signal"] != "BOTH_2XX_SAME_SCHEMA_DIFFERENT_DATA_CHECK_BOLA" {
		t.Fatalf("expected same-schema diff signal, got %+v", diff2)
	}
	changed, _ := diff2["json_changed_fields"].(map[string]map[string]string)
	if changed["email"]["a"] != "victim@corp.test" || changed["email"]["b"] != "attacker@corp.test" {
		t.Fatalf("expected email diff, got %+v", changed)
	}

	// Case 3: Owner 200 vs cross-user 403 -> properly denied
	denied := &recordedHTTPResponse{
		ID: "hr-4", Session: "user_b", Status: 403, BodyBytes: 22, SHA256: "errhash",
		Body: `{"error":"forbidden"}`,
	}
	diff3 := computeStructuredResponseDiff(owner, denied)
	if diff3["authz_signal"] != "B_DENIED_OR_NOT_FOUND" {
		t.Fatalf("expected B_DENIED_OR_NOT_FOUND, got %+v", diff3)
	}
}
