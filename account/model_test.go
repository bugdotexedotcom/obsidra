package account

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The registry needs to show who registered an account and why one is failing, while the
// list shape must keep leaking nothing. These tests pin both at the model boundary.
func TestPublicAccountCarriesAttributionAndVerificationError(t *testing.T) {
	full := sampleAccount()
	full.TaskID = 446
	full.CreatedBy = "task-446-worker-8107"
	full.VerificationError = "mailbox rejected the verification message"

	public := full.Public()
	if public.TaskID != 446 || public.CreatedBy != "task-446-worker-8107" {
		t.Fatalf("Public() dropped attribution: %+v", public)
	}
	if public.VerificationError != full.VerificationError {
		t.Fatalf("Public() dropped the verification error: %+v", public)
	}
	encoded, err := json.Marshal(public)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"task_id":446`, `"created_by":"task-446-worker-8107"`, `"verification_error":"mailbox rejected the verification message"`} {
		if !strings.Contains(string(encoded), want) {
			t.Fatalf("public JSON missing %s: %s", want, encoded)
		}
	}
	assertNoCanary(t, "public JSON", string(encoded))
}

func TestVaultRoundTripsTaskAttribution(t *testing.T) {
	vault, path := newTempVault(t)
	record := sampleAccount()
	record.TaskID = 446
	record.CreatedBy = "task-446-worker-8107"
	if err := vault.Save(record); err != nil {
		t.Fatal(err)
	}
	reopened := NewVault(path)
	list, err := reopened.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("List = %+v, %v", list, err)
	}
	if list[0].TaskID != 446 || list[0].CreatedBy != "task-446-worker-8107" {
		t.Fatalf("attribution did not survive a reload: %+v", list[0])
	}
}

// A vault written by the previous build has no attribution fields; it must keep loading
// instead of failing closed on a schema it predates.
func TestVaultLoadsARecordWithoutAttributionFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test_accounts.json")
	legacy := `{"version":1,"accounts":[{"id":"legacy-1","host":"example.com","email":"a@example.com","password":"` + passwordCanary + `","status":"active","provider":"manual","provider_account_id":"","provider_token":"","verification_error":"","lease_owner":"","lease_expires_at":"0001-01-01T00:00:00Z","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}]}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := NewVault(path).List()
	if err != nil || len(list) != 1 {
		t.Fatalf("List = %+v, %v", list, err)
	}
	if list[0].ID != "legacy-1" || list[0].TaskID != 0 || list[0].CreatedBy != "" {
		t.Fatalf("legacy record = %+v", list[0])
	}
	assertNoCanary(t, "legacy list", mustRedactedJSON(t, list[0]))
}

func mustRedactedJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}
