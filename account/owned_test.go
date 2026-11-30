package account

import (
	"errors"
	"testing"
	"time"
)

func TestOwnedVaultMutationsRespectActiveLeases(t *testing.T) {
	vault, _ := newTempVault(t)
	saveSample(t, vault)
	if _, err := vault.Acquire("acct-1", "worker-owner", time.Hour); err != nil {
		t.Fatal(err)
	}
	overwrite := sampleAccount()
	overwrite.Password = "replacement-password"
	if err := vault.SaveOwned(overwrite, "different-worker"); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("foreign SaveOwned error = %v, want ErrLeaseHeld", err)
	}
	if _, err := vault.RevealOwned("acct-1", "different-worker"); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("foreign RevealOwned error = %v, want ErrLeaseHeld", err)
	}
	if err := vault.PatchVerification("acct-1", "different-worker", "verified", ""); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("foreign PatchVerification error = %v, want ErrLeaseHeld", err)
	}
	if err := vault.DeleteOwned("acct-1", "different-worker"); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("foreign DeleteOwned error = %v, want ErrLeaseHeld", err)
	}
	stored, err := vault.RevealOwned("acct-1", "worker-owner")
	if err != nil || stored.Password != passwordCanary || stored.Status != "active" {
		t.Fatalf("foreign operations changed state: %+v err=%v", stored, err)
	}

	if err := vault.PatchVerification("acct-1", "worker-owner", "verified", ""); err != nil {
		t.Fatalf("owner status patch: %v", err)
	}
	stored, err = vault.RevealOwned("acct-1", "worker-owner")
	if err != nil || stored.Status != "verified" || stored.LeaseOwner != "worker-owner" {
		t.Fatalf("owner status patch lost state: %+v err=%v", stored, err)
	}
	if err := vault.DeleteOwned("acct-1", "worker-owner"); err != nil {
		t.Fatalf("owner delete: %v", err)
	}
}
