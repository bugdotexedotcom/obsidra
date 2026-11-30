package agent

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	acperm "obsidra-sdk/permission"
	"obsidra/account"
)

// The registry lists which scan added an account. The run identity is the only source
// the model cannot choose, so both write paths must take it from the context.
func TestAccountRegisterAndImportRecordTheRunIdentity(t *testing.T) {
	resetAccountRegistrationCoordinatorForTest()
	vault := &fakeAccountVault{accounts: map[string]account.Account{}}
	runtime := &accountToolRuntime{deps: accountToolDependencies{
		now:        time.Now,
		loadVault:  func() (accountVault, error) { return vault, nil },
		loadConfig: func() (account.Config, error) { return account.Config{Provider: "manual"}, nil },
		mailboxFor: func(account.Config) account.Mailbox { return &fakeAccountMailbox{} },
		authorize: func(context.Context, string, json.RawMessage) acperm.Decision {
			return acperm.Allowed()
		},
	}, vault: vault}

	workerCtx := WithRunInfo(context.Background(), RunInfo{TaskID: 446, IntentID: 8107})
	if _, err := runtime.dispatch(workerCtx, accountToolInput{
		Action: "register", Host: "attribution-register.test", Email: "a@attribution-register.test", Count: 1,
	}); err != nil {
		t.Fatalf("register: %v", err)
	}
	var registered account.Account
	for _, record := range vault.accounts {
		if record.Host == "attribution-register.test" {
			registered = record
		}
	}
	if registered.ID == "" {
		t.Fatal("register did not save an account")
	}
	if registered.TaskID != 446 || registered.CreatedBy != "task-446-worker-8107" {
		t.Fatalf("register attribution = task %d / %q", registered.TaskID, registered.CreatedBy)
	}

	importCtx := WithRunInfo(context.Background(), RunInfo{TaskID: 7})
	if _, err := runtime.dispatch(importCtx, accountToolInput{
		Action: "import", Host: "attribution-import.test", Email: "b@attribution-import.test", ID: "imported-1",
	}); err != nil {
		t.Fatalf("import: %v", err)
	}
	imported, present := vault.accounts["imported-1"]
	if !present {
		t.Fatal("import did not save the account")
	}
	if imported.TaskID != 7 || imported.CreatedBy != "task-7" {
		t.Fatalf("import attribution = task %d / %q", imported.TaskID, imported.CreatedBy)
	}
}
