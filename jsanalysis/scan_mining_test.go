package jsanalysis

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func TestScanMinesModernBugBountySignalsAndSourceMaps(t *testing.T) {
	// Include an inline source map whose recovered original source contains a
	// cloud bucket, GraphQL mutation, postMessage listener, gRPC service, and secret.
	origSrc := `
window.addEventListener("message", (e) => { document.body.innerHTML = e.data; });
const q = "mutation PromoteOrgMember($id: ID!) { promote(id: $id) { ok } }";
const svc = { typeName: "aiserver.v1.AdminBillingService" };
const bucket = "https://acme-internal-backups.s3.amazonaws.com/export.zip";
const key = "sk-proj-abcdefghijklmnopqrstuvwxyz1234567890";
if (user.isSuperAdmin) { console.log(process.env.NEXT_PUBLIC_INTERNAL_API); }
`
	smJSON := `{"version":3,"sources":["src/admin.ts"],"sourcesContent":[` + quoteJSONString(origSrc) + `]}`
	b64 := base64.StdEncoding.EncodeToString([]byte(smJSON))
	bundle := []byte("// minified wrapper\n//# sourceMappingURL=data:application/json;base64," + b64 + "\n")

	sum := sha256.Sum256(bundle)
	res, err := Analyze(File{
		ID:     1,
		URL:    "https://app.target.test/assets/admin.js",
		SHA256: hex.EncodeToString(sum[:]),
	}, bundle, Options{BaseURL: "https://app.target.test/assets/admin.js"})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}

	gotSecrets := map[string]bool{}
	for _, s := range res.SecretFindings {
		if k, ok := s["kind"].(string); ok {
			gotSecrets[k] = true
		}
	}
	if !gotSecrets["openai_api_key"] {
		t.Fatalf("expected openai_api_key from recovered sourcemap, got %+v", res.SecretFindings)
	}

	gotSinks := map[string]string{}
	for _, sk := range res.Sinks {
		k, _ := sk["kind"].(string)
		lbl, _ := sk["label"].(string)
		gotSinks[k] = lbl
	}
	for _, want := range []string{"postMessage-listener", "graphql-operation", "grpc-service", "cloud-storage", "client-auth-gate", "env-public-config"} {
		if _, ok := gotSinks[want]; !ok {
			t.Fatalf("missing mined signal %q in sinks: %+v", want, res.Sinks)
		}
	}
	if gotSinks["graphql-operation"] != "PromoteOrgMember" {
		t.Fatalf("graphql-operation label = %q, want PromoteOrgMember", gotSinks["graphql-operation"])
	}
	if gotSinks["grpc-service"] != "aiserver.v1.AdminBillingService" {
		t.Fatalf("grpc-service label = %q, want aiserver.v1.AdminBillingService", gotSinks["grpc-service"])
	}
}

func quoteJSONString(s string) string {
	out := `"`
	for _, r := range s {
		switch r {
		case '"':
			out += `\"`
		case '\\':
			out += `\\`
		case '\n':
			out += `\n`
		default:
			out += string(r)
		}
	}
	return out + `"`
}
