package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	acperm "obsidra-sdk/permission"
	"obsidra-sdk/tool"
	"obsidra/account"
)

func newRealVaultAccountTool(vault *account.Vault, mailbox account.Mailbox) tool.CoreTool {
	return newObsidraTestAccountTool(accountToolDependencies{
		loadVault: func() (accountVault, error) { return vault, nil },
		loadConfig: func() (account.Config, error) {
			return account.Config{Provider: "mailtm"}, nil
		},
		mailboxFor: func(account.Config) account.Mailbox { return mailbox },
		authorize: func(context.Context, string, json.RawMessage) acperm.Decision {
			return acperm.Allowed()
		},
	})
}

func TestObsidraTestAccountActiveLeaseGuardsImportDeleteVerify(t *testing.T) {
	for _, action := range []string{"import", "delete", "verify"} {
		t.Run(action, func(t *testing.T) {
			vault := account.NewVault(fmt.Sprintf("%s/test_accounts.json", t.TempDir()))
			if err := vault.Save(account.Account{ID: "leased", Host: "target.example", Email: "original@example.test", Password: accountTestPassword, Provider: "mailtm", ProviderToken: accountTestToken, Status: "pending_verification"}); err != nil {
				t.Fatal(err)
			}
			if _, err := vault.Acquire("leased", "owner-a", time.Hour); err != nil {
				t.Fatal(err)
			}
			mailbox := &fakeAccountMailbox{}
			coreTool := newRealVaultAccountTool(vault, mailbox)
			raw := fmt.Sprintf(`{"action":%q,"id":"leased","owner":"owner-b"}`, action)
			if action == "import" {
				raw = fmt.Sprintf(`{"action":"import","id":"leased","owner":"owner-b","host":"target.example","email":"replacement@example.test","password":%q}`, accountTestPassword)
			}
			result := callAccountTool(t, coreTool, raw)
			if !result.IsError || !strings.Contains(result.Flatten(), "another owner") {
				t.Fatalf("foreign active-lease %s was accepted: %q", action, result.Flatten())
			}
			if action == "verify" && mailbox.pollCalls != 0 {
				t.Fatal("foreign lease holder polled verification mail")
			}
			stored, err := vault.Reveal("leased")
			if err != nil || stored.Email != "original@example.test" || stored.Status != "pending_verification" {
				t.Fatalf("foreign %s changed or deleted leased record: %+v err=%v", action, stored, err)
			}
		})
	}
}

type blockingAccountMailbox struct {
	fake    *fakeAccountMailbox
	started chan struct{}
	release chan struct{}
}

func (m *blockingAccountMailbox) CreateInbox(ctx context.Context, record account.Account) (account.Account, error) {
	return m.fake.CreateInbox(ctx, record)
}

func (m *blockingAccountMailbox) Poll(ctx context.Context, record account.Account, match account.MatchRule) (account.Message, error) {
	message, err := m.fake.Poll(ctx, record, match)
	if err != nil {
		return account.Message{}, err
	}
	close(m.started)
	select {
	case <-m.release:
		return message, nil
	case <-ctx.Done():
		return account.Message{}, ctx.Err()
	}
}

func (m *blockingAccountMailbox) EmailCheck(ctx context.Context) (account.CheckResult, error) {
	return m.fake.EmailCheck(ctx)
}

func TestObsidraTestAccountVerifyDoesNotOverwriteConcurrentImport(t *testing.T) {
	vaultPath := fmt.Sprintf("%s/test_accounts.json", t.TempDir())
	vault := account.NewVault(vaultPath)
	if err := vault.Save(account.Account{ID: "atomic", Host: "target.example", Role: "original", Email: "old@example.test", Password: accountTestPassword, Provider: "mailtm", ProviderToken: accountTestToken, Status: "pending_verification"}); err != nil {
		t.Fatal(err)
	}
	mailbox := &blockingAccountMailbox{
		fake: &fakeAccountMailbox{}, started: make(chan struct{}), release: make(chan struct{}),
	}
	reconstructedVault := account.NewVault(vaultPath)
	importer := newRealVaultAccountTool(reconstructedVault, &fakeAccountMailbox{})
	verifier := newRealVaultAccountTool(vault, mailbox)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	completed := make(chan tool.Result, 1)
	go func() {
		result, err := verifier.Call(ctx, []byte(`{"action":"verify","id":"atomic","owner":"worker-atomic"}`), nil)
		if err != nil {
			t.Errorf("verify transport error: %v", err)
		}
		completed <- result
	}()
	select {
	case <-mailbox.started:
	case <-time.After(5 * time.Second):
		t.Fatal("verification did not reach the controlled poll boundary")
	}
	updated := callAccountTool(t, importer, `{"action":"import","id":"atomic","owner":"worker-atomic","host":"target.example","role":"replacement","email":"new@example.test","password":"replacement-test-password-99f7d573","provider":"mailtm","provider_token":"replacement-provider-token-8d5083e4"}`)
	if updated.IsError {
		t.Fatalf("concurrent import failed: %q", updated.Flatten())
	}
	close(mailbox.release)
	select {
	case result := <-completed:
		if result.IsError {
			t.Fatalf("verification failed after concurrent import: %q", result.Flatten())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("verification did not release")
	}
	stored, err := vault.Reveal("atomic")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Email != "new@example.test" || stored.Role != "replacement" || stored.Password != "replacement-test-password-99f7d573" || stored.ProviderToken != "replacement-provider-token-8d5083e4" || stored.Status != "verified" {
		t.Fatalf("verification overwrote concurrent import: %s status=%q", stored.String(), stored.Status)
	}
}

func TestObsidraTestAccountRejectsLooseEmailConfigBeforeRegistration(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows mode bits do not represent POSIX ACL protection")
	}
	t.Setenv("HOME", t.TempDir())
	accountsPath, emailPath, err := account.DefaultPaths()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(emailPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(emailPath, []byte("OBSIDRA_TEST_EMAIL_PROVIDER=mailtm\nOBSIDRA_MAILTM_BASE=https://api.mail.tm\nOBSIDRA_IMAP_PASSWORD=loose-read-secret-canary\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mailbox := &fakeAccountMailbox{}
	vault := account.NewVault(accountsPath)
	coreTool := newObsidraTestAccountTool(accountToolDependencies{
		loadVault:  func() (accountVault, error) { return vault, nil },
		mailboxFor: func(account.Config) account.Mailbox { return mailbox },
		authorize: func(context.Context, string, json.RawMessage) acperm.Decision {
			return acperm.Allowed()
		},
	})
	resetAccountRegistrationCoordinatorForTest()
	result := callAccountTool(t, coreTool, `{"action":"register","host":"protected-read.example"}`)
	if !result.IsError || mailbox.createCalls != 0 {
		t.Fatalf("loose email config was accepted for register: %q calls=%d", result.Flatten(), mailbox.createCalls)
	}
	records, err := vault.List()
	if err != nil || len(records) != 0 {
		t.Fatalf("rejected config produced account state: count=%d err=%v", len(records), err)
	}
	if strings.Contains(result.Flatten(), "loose-read-secret-canary") {
		t.Fatal("config rejection echoed its secret")
	}
}
