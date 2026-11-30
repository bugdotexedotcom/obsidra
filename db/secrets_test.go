package db

import (
	"strings"
	"testing"
)

func secretKey(fill byte) []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = fill
	}
	return key
}

func TestSealAndOpenRoundTrip(t *testing.T) {
	key := secretKey(7)
	sealed, err := sealSecret(key, "sk-live-abcdef123456")
	if err != nil {
		t.Fatalf("sealSecret: %v", err)
	}
	if !isSealed(sealed) {
		t.Fatalf("sealed value %q is not marked as sealed", sealed)
	}
	if strings.Contains(sealed, "sk-live") {
		t.Fatal("sealed value still contains the plaintext")
	}
	got, err := openSecret(key, sealed)
	if err != nil {
		t.Fatalf("openSecret: %v", err)
	}
	if got != "sk-live-abcdef123456" {
		t.Fatalf("round trip = %q", got)
	}
}

func TestSealedValuesAreNotDeterministic(t *testing.T) {
	key := secretKey(7)
	a, _ := sealSecret(key, "same-plaintext")
	b, _ := sealSecret(key, "same-plaintext")
	if a == b {
		t.Fatal("two seals of the same plaintext are identical; the nonce is not random")
	}
}

func TestOpenRejectsWrongKey(t *testing.T) {
	sealed, err := sealSecret(secretKey(7), "sk-live")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openSecret(secretKey(9), sealed); err == nil {
		t.Fatal("a sealed value opened under the wrong key, want an error")
	}
}

// TestOpenPassesThroughPlaintext keeps the upgrade path working: rows written
// before a master key existed are plaintext and must stay readable.
func TestOpenPassesThroughPlaintext(t *testing.T) {
	got, err := openSecret(secretKey(7), "sk-plain-legacy")
	if err != nil || got != "sk-plain-legacy" {
		t.Fatalf("openSecret(plaintext) = (%q, %v)", got, err)
	}
	got, err = openSecret(nil, "sk-plain-legacy")
	if err != nil || got != "sk-plain-legacy" {
		t.Fatalf("openSecret(plaintext, no key) = (%q, %v)", got, err)
	}
}

// TestOpenSealedWithoutKeyIsAnError: removing the key must fail loudly for
// encrypted rows instead of serving a truncated ciphertext as an API key.
func TestOpenSealedWithoutKeyIsAnError(t *testing.T) {
	sealed, err := sealSecret(secretKey(7), "sk-live")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openSecret(nil, sealed); err == nil {
		t.Fatal("a sealed value opened without a master key, want an error")
	}
}
