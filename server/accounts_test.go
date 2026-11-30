package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	acperm "obsidra-sdk/permission"
	"obsidra/agent"
)

func TestAccountActionAutoApprovableCoversProvisioningOnly(t *testing.T) {
	for _, action := range []string{"register", "import", "verify", "confirm", "email_check"} {
		if !accountActionAutoApprovable(action) {
			t.Fatalf("%q must be auto-approvable", action)
		}
	}
	// Destructive and disclosure actions (and the read-only ones, which never ask) stay out.
	for _, action := range []string{"delete", "get", "list", "plan", "lease", "renew_lease", "release_lease", "lease_status"} {
		if accountActionAutoApprovable(action) {
			t.Fatalf("%q must not be auto-approvable", action)
		}
	}
}

// The switch is read per call: with it on, provisioning skips the ask instead of blocking a
// worker; with it off, the ask path is unchanged.
func TestAccountAutoApproveSettingSkipsTheAskForProvisioning(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if err := m.pg.SetBool(settingAccountAutoApprove, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.pg.SetBool(settingAccountAutoApprove, false)
		agent.AuthorizeAccountAction = nil
		agent.AccountConfigLoader = nil
	})

	wireToolsWithAccounts(m)
	if agent.AuthorizeAccountAction == nil {
		t.Fatal("the account authorization gate was not installed")
	}
	// A bounded context: if the gate asked instead of pre-authorizing, this call would block
	// until the ask window and then deny.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	decision := agent.AuthorizeAccountAction(ctx, "register", json.RawMessage(`{"host":"www.corporatetools.com"}`))
	if decision.Behavior != acperm.Allow {
		t.Fatalf("register decision = %+v, want allow under the setting", decision)
	}

	// Deleting an account is not covered, whatever the setting says.
	if accountActionPreAuthorized(m, "delete", nil) {
		t.Fatal("delete must never be pre-authorized")
	}
	// The gate reads the setting on every call: turning it off ends the pre-authorization.
	if err := m.pg.SetBool(settingAccountAutoApprove, false); err != nil {
		t.Fatal(err)
	}
	if accountActionPreAuthorized(m, "register", nil) {
		t.Fatal("register is still pre-authorized after the setting was turned off")
	}
}

// TestAccountAutoApproveCoversCredentialReveal: an unattended task must be able to
// read the password of an account it just created; delete stays gated.
func TestAccountAutoApproveCoversCredentialReveal(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if err := m.pg.SetBool(settingAccountAutoApprove, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.SetBool(settingAccountAutoApprove, false) })

	reveal := json.RawMessage(`{"action":"get","reveal":true}`)
	plain := json.RawMessage(`{"action":"get"}`)
	if !accountActionPreAuthorized(m, "get", reveal) {
		t.Fatal("get+reveal must be pre-authorized while the setting is on")
	}
	if accountActionPreAuthorized(m, "get", plain) {
		t.Fatal("a plain get is read-only and never asks; it must not be treated as sensitive")
	}
	if accountActionPreAuthorized(m, "delete", reveal) {
		t.Fatal("delete must stay gated")
	}
	if err := m.pg.SetBool(settingAccountAutoApprove, false); err != nil {
		t.Fatal(err)
	}
	if accountActionPreAuthorized(m, "get", reveal) {
		t.Fatal("reveal is pre-authorized after the setting was turned off")
	}
}
