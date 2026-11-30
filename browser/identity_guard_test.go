package browser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obsidra/requestpolicy"
)

// The identity guard: the common-Chrome identity must hold everywhere it is
// enforced, and no production target-facing path may sabotage it. The
// browser's stealth posture belongs to the backend (Obscura's own stealth,
// Chromium defaults) — this package must never inject contradictory
// fingerprint scripts or headers on top of it, and the default assessment
// identity must stay Chrome-family so the identity audit's client-hint
// contract is satisfiable.
func TestIdentityGuardNoFingerprintInjection(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(".", name))
		if err != nil {
			t.Fatal(err)
		}
		src := string(raw)
		// Reading the webdriver flag (comparison) is the audit probe; setting
		// it (assignment) would be a fingerprint contradiction. Match only a
		// real assignment: "navigator.webdriver =" not followed by another
		// "=" (which would make it a comparison).
		for i := 0; i+len("navigator.webdriver =") <= len(src); i++ {
			if src[i:i+len("navigator.webdriver =")] != "navigator.webdriver =" {
				continue
			}
			if i+len("navigator.webdriver =") < len(src) && src[i+len("navigator.webdriver =")] == '=' {
				continue // "==" or "===" comparison: the audit probe, allowed
			}
			t.Fatalf("%s assigns navigator.webdriver — fingerprint injection is forbidden", name)
		}
		// Overriding client hints on top of backend stealth contradicts the
		// identity the audit enforces; the backend owns sec-ch-ua.
		if strings.Contains(src, `"sec-ch-ua`) && strings.Contains(src, "Header.Set") {
			t.Fatalf("%s sets a sec-ch-ua client-hint header — the backend owns client hints", name)
		}
		if strings.Contains(src, "--disable-blink-features") {
			t.Fatalf("%s passes --disable-blink-features — contradictory stealth flags are forbidden", name)
		}
	}
}

func TestIdentityGuardDefaultIdentityIsChromeFamily(t *testing.T) {
	ua := requestpolicy.DefaultAssessmentUserAgent
	if !strings.Contains(ua, "Chrome/") {
		t.Fatalf("default assessment identity is not Chrome-family, so Chrome client hints cannot match it: %q", ua)
	}
	for _, forbidden := range []string{"HeadlessChrome", "headless"} {
		if strings.Contains(ua, forbidden) {
			t.Fatalf("default assessment identity advertises headless: %q", ua)
		}
	}
}
