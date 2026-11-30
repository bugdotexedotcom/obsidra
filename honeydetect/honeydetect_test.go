package honeydetect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSignatures(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "honeypot.json")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

const testSignatures = `{"signatures":[
  {"name":"cowrie_default_ssh_banner","product":"Cowrie","confidence":0.99,"source":"t","match":{"banner_substr":"OpenSSH_6.0p1 Debian-4+deb7u2"}},
  {"name":"hfish_default_web_xjs","product":"HFish","confidence":0.85,"source":"t","match":{"port":8080,"http_body_substr":"x.js"}},
  {"name":"dionaea_default_cert_subject","product":"Dionaea","confidence":0.95,"source":"t","match":{"cert_subject_substr":"Nepenthes Development Team"}},
  {"name":"empty_match_never_hits","product":"X","confidence":1.0,"source":"t","match":{}}
]}`

// TestEvaluateHitsHighestConfidence: the score is the strongest matching
// signature, so one decisive fingerprint is enough.
func TestEvaluateHitsHighestConfidence(t *testing.T) {
	e := NewEngine(writeSignatures(t, testSignatures))
	score, evidence := e.Evaluate(ServiceView{Port: 22, Banner: "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2"})
	if score != 0.99 || len(evidence) != 1 {
		t.Fatalf("cowrie banner: score=%v evidence=%v", score, evidence)
	}
}

// TestEvaluateRequiresEveryCondition: a signature with several conditions only
// matches when all of them hold, so a shared body string is not enough.
func TestEvaluateRequiresEveryCondition(t *testing.T) {
	e := NewEngine(writeSignatures(t, testSignatures))
	if score, _ := e.Evaluate(ServiceView{Port: 80, Body: "see x.js"}); score != 0 {
		t.Fatalf("port mismatch scored %v", score)
	}
	if score, _ := e.Evaluate(ServiceView{Port: 8080, Body: "see x.js"}); score != 0.85 {
		t.Fatalf("port+body match scored %v", score)
	}
}

// TestEvaluateFoldsCase: banners and certificate subjects drift in case, so the
// signature match ignores it.
func TestEvaluateFoldsCase(t *testing.T) {
	e := NewEngine(writeSignatures(t, testSignatures))
	score, _ := e.Evaluate(ServiceView{CertSubject: "C=DE, CN=nepenthes development team, O=dionaea.carnivore.it"})
	if score != 0.95 {
		t.Fatalf("certificate subject match scored %v", score)
	}
}

func TestEvaluateNoMatch(t *testing.T) {
	e := NewEngine(writeSignatures(t, testSignatures))
	score, evidence := e.Evaluate(ServiceView{Port: 22, Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"})
	if score != 0 || evidence != nil {
		t.Fatalf("clean host: score=%v evidence=%v", score, evidence)
	}
}

// TestEmbeddedSignaturesAreUsable: the bundled library must work with no file on
// disk, otherwise every deployment without a seeded signatures file is blind.
func TestEmbeddedSignaturesAreUsable(t *testing.T) {
	sigs := parseSignatures(embeddedSignatures)
	if len(sigs) < 5 {
		t.Fatalf("embedded library has %d signatures", len(sigs))
	}
	for _, s := range sigs {
		if s.Name == "" || s.Product == "" || s.Source == "" || s.Confidence <= 0 || s.Match.empty() {
			t.Fatalf("incomplete embedded signature: %+v", s)
		}
	}
	score, evidence := Evaluate(ServiceView{Banner: "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2"})
	if score < 0.9 || len(evidence) == 0 || !strings.Contains(strings.Join(evidence, ","), "cowrie") {
		t.Fatalf("default engine did not recognise the cowrie banner: %v %v", score, evidence)
	}
}
