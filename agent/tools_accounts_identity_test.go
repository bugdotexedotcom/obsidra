package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	acperm "obsidra-sdk/permission"
	"obsidra/account"
)

const aliasTestBase = "bugdotexe@wearehackerone.com"

// identityRuntime builds a runtime whose task carries the identity mode under test. The
// mode is resolved per task id, which is what makes it enforceable: the model never
// supplies it.
func identityRuntime(t *testing.T, vault *fakeAccountVault, mailbox account.Mailbox, provider, mode, aliasBase string) *accountToolRuntime {
	t.Helper()
	resetAccountRegistrationCoordinatorForTest()
	return &accountToolRuntime{deps: accountToolDependencies{
		now:       time.Now,
		loadVault: func() (accountVault, error) { return vault, nil },
		loadConfig: func() (account.Config, error) {
			// An alias-capable runtime needs a usable IMAP backend: register refuses an
			// opted-in alias against a blank mailbox (see tools_accounts.go), so the fixture
			// must look like a configured mailbox.
			return account.Config{
				Provider: provider, IMAPPassword: accountTestPassword,
				IMAPHost: "imap.example.test", IMAPPort: 993, IMAPUser: "researcher@example.test", IMAPTLS: true,
			}, nil
		},
		mailboxFor: func(account.Config) account.Mailbox { return mailbox },
		authorize:  func(context.Context, string, json.RawMessage) acperm.Decision { return acperm.Allowed() },
		identityForTask: func(int64) (string, error) {
			return mode, nil
		},
		researcherAliases: func() (map[string]string, error) {
			return map[string]string{account.AliasFamilyHackerOne: aliasBase}, nil
		},
	}, vault: vault}
}

func taskContext(taskID int64) context.Context {
	return WithRunInfo(context.Background(), RunInfo{TaskID: taskID})
}

// runAccountInput dispatches one account-tool call as a run of the given task.
func runAccountInput(t *testing.T, runtime *accountToolRuntime, taskID int64, input accountToolInput) string {
	t.Helper()
	result, err := runtime.dispatch(taskContext(taskID), input)
	if err != nil {
		t.Fatalf("tool returned a transport error: %v", err)
	}
	if result.IsError {
		return string(result.Flatten())
	}
	return ""
}

// The alias provider is a per-task decision. A task that never opted in must not be able to
// reach the shared alias mailbox even if the configured provider is the alias one.
// Configuring the researcher-alias mailbox backend must not take provisioning away from
// tasks that never opted in: they keep disposable inboxes. Refusing here broke every existing
// task on the live instance when the provider setting was switched to IMAP.
func TestAccountRegisterFallsBackToDisposableInboxesWithoutTheOptIn(t *testing.T) {
	vault := newFakeAccountVault()
	runtime := identityRuntime(t, vault, &fakeAccountMailbox{}, "imap", account.IdentityDefault, aliasTestBase)

	message := runAccountInput(t, runtime, 412, accountToolInput{
		Action: "register", Host: "alias-gate.test", Count: 1,
	})
	if message != "" {
		t.Fatalf("register under a task without the opt-in was refused: %q", message)
	}
	if len(vault.accounts) != 1 {
		t.Fatalf("registered %d accounts, want 1", len(vault.accounts))
	}
	for _, record := range vault.accounts {
		if record.Provider != "mailtm" {
			t.Fatalf("provider = %q, want mailtm for a task that did not opt in", record.Provider)
		}
		if strings.Contains(record.Email, "wearehackerone") || strings.Contains(record.Email, "bugcrowdninja") {
			t.Fatalf("a non-opted task received a researcher alias address: %q", record.Email)
		}
	}
}

// An opted-in task registers against the alias mailbox with addresses derived from the task
// id, the role and the account index, so two accounts never share one address.
func TestAccountRegisterAliasUsesDerivedAddresses(t *testing.T) {
	vault := newFakeAccountVault()
	runtime := identityRuntime(t, vault, &fakeAccountMailbox{}, "mailtm", account.IdentityResearcherAlias, aliasTestBase)

	message := runAccountInput(t, runtime, 412, accountToolInput{
		Action: "register", Host: "alias-register.test", Count: 2, Roles: []string{"viewer", "editor"},
	})
	if message != "" {
		t.Fatalf("aliased registration was refused: %q", message)
	}
	if len(vault.accounts) != 2 {
		t.Fatalf("registered %d accounts, want 2", len(vault.accounts))
	}
	want := map[string]bool{
		"bugdotexe+task412-viewer-1@wearehackerone.com": false,
		"bugdotexe+task412-editor-2@wearehackerone.com": false,
	}
	for _, record := range vault.accounts {
		if record.Provider != "imap" {
			t.Fatalf("aliased account provider = %q, want imap", record.Provider)
		}
		seen, known := want[record.Email]
		if !known {
			t.Fatalf("aliased account email %q is not a derived address", record.Email)
		}
		if seen {
			t.Fatalf("two accounts shared the derived address %q", record.Email)
		}
		want[record.Email] = true
	}
	for email, seen := range want {
		if !seen {
			t.Fatalf("derived address %q was never used", email)
		}
	}
}

// Importing into the alias mailbox also requires the opt-in: the guard from the previous
// change still applies first, so an addressless import reports the address requirement.
// Importing on the alias still has to name the family (or run in an opted-in task): the
// provider field alone is not an opt-in.
func TestAccountImportAliasNeedsAFamilyOrTheTaskOptIn(t *testing.T) {
	vault := newFakeAccountVault()
	runtime := identityRuntime(t, vault, &fakeAccountMailbox{}, "mailtm", account.IdentityDefault, aliasTestBase)

	message := runAccountInput(t, runtime, 412, accountToolInput{
		Action: "import", Host: "target.example", Provider: "imap", Role: "viewer",
		Email: "bugdotexe+task412-viewer-1@wearehackerone.com",
	})
	if !strings.Contains(message, "needs researcher_alias_family") {
		t.Fatalf("aliased import without a family = %q, want a refusal naming the family", message)
	}
	if len(vault.accounts) != 0 {
		t.Fatalf("a refused import persisted %d accounts", len(vault.accounts))
	}
}

// The worker or planner decides from the program's description: any task may opt ONE account
// into an alias family at registration time, without the task being pre-switched.
func TestAccountRegisterSelfOptsAnAccountIntoAFamily(t *testing.T) {
	vault := newFakeAccountVault()
	runtime := identityRuntime(t, vault, &fakeAccountMailbox{}, "mailtm", account.IdentityDefault, aliasTestBase)

	message := runAccountInput(t, runtime, 412, accountToolInput{
		Action: "register", Host: "self-opt-in.test", Count: 1, Roles: []string{"viewer"},
		ResearcherAliasFamily: "hackerone",
	})
	if message != "" {
		t.Fatalf("self opt-in registration was refused: %q", message)
	}
	if len(vault.accounts) != 1 {
		t.Fatalf("registered %d accounts, want 1", len(vault.accounts))
	}
	for _, record := range vault.accounts {
		if want := "bugdotexe+task412-viewer-1@wearehackerone.com"; record.Email != want {
			t.Fatalf("registered email = %q, want %q", record.Email, want)
		}
		if record.Provider != "imap" {
			t.Fatalf("provider = %q, want imap", record.Provider)
		}
	}
}

// Importing with an explicit family stores the derived address on a task that never opted in.
func TestAccountImportSelfOptsAnAccountIntoAFamily(t *testing.T) {
	vault := newFakeAccountVault()
	runtime := familyRuntime(t, vault, &fakeAccountMailbox{}, account.IdentityDefault, account.AliasFamilyHackerOne)

	message := runAccountInput(t, runtime, 412, accountToolInput{
		Action: "import", Host: "self-opt-in-import.test", Provider: "imap", Role: "viewer", ID: "self-1",
		Email:                 "bugdotexe+task412-viewer-1@wearehackerone.com",
		ResearcherAliasFamily: "hackerone",
	})
	if message != "" {
		t.Fatalf("self opt-in import was refused: %q", message)
	}
	stored, present := vault.accounts["self-1"]
	if !present || stored.Email != "bugdotexe+task412-viewer-1@wearehackerone.com" {
		t.Fatalf("stored = %+v", stored)
	}
}

// A call that contradicts the task's own opt-in is refused instead of silently splitting the
// task's accounts across two alias families.
func TestAccountAliasFamilyContradictingTheTaskIsRefused(t *testing.T) {
	vault := newFakeAccountVault()
	runtime := familyRuntime(t, vault, &fakeAccountMailbox{}, account.IdentityResearcherAlias, account.AliasFamilyHackerOne)

	message := runAccountInput(t, runtime, 412, accountToolInput{
		Action: "register", Host: "contradict.test", Count: 1, Roles: []string{"viewer"},
		ResearcherAliasFamily: "bugcrowd",
	})
	if !strings.Contains(message, "contradicts") {
		t.Fatalf("contradicting family = %q, want a refusal", message)
	}
	if len(vault.accounts) != 0 {
		t.Fatalf("a refused registration persisted %d accounts", len(vault.accounts))
	}
}

// The address is server-derived, so an import may only state the address this task actually
// derives; a model-chosen variant is refused with the correct one named.
func TestAccountImportAliasRejectsAModelChosenAddress(t *testing.T) {
	vault := newFakeAccountVault()
	runtime := identityRuntime(t, vault, &fakeAccountMailbox{}, "mailtm", account.IdentityResearcherAlias, aliasTestBase)

	message := runAccountInput(t, runtime, 412, accountToolInput{
		Action: "import", Host: "target.example", Provider: "imap", Role: "viewer",
		Email: "bugdotexe+viewer@wearehackerone.com",
	})
	if !strings.Contains(message, "bugdotexe+task412-viewer-1@wearehackerone.com") {
		t.Fatalf("aliased import with a model-chosen address = %q, want the derived address named", message)
	}
	if len(vault.accounts) != 0 {
		t.Fatalf("a refused aliased import persisted %d accounts", len(vault.accounts))
	}
}

func TestAccountImportAliasStoresTheDerivedAddress(t *testing.T) {
	vault := newFakeAccountVault()
	runtime := identityRuntime(t, vault, &fakeAccountMailbox{}, "mailtm", account.IdentityResearcherAlias, aliasTestBase)

	message := runAccountInput(t, runtime, 412, accountToolInput{
		Action: "import", Host: "target.example", Provider: "imap", Role: "viewer", ID: "alias-1",
		Email: "bugdotexe+task412-viewer-1@wearehackerone.com",
	})
	if message != "" {
		t.Fatalf("aliased import with the derived address was refused: %q", message)
	}
	stored, present := vault.accounts["alias-1"]
	if !present {
		t.Fatal("aliased import was not persisted")
	}
	if stored.Provider != "imap" || stored.Email != "bugdotexe+task412-viewer-1@wearehackerone.com" {
		t.Fatalf("stored provider/email = %q / %q", stored.Provider, stored.Email)
	}
}

// An opted-in task with no configured base is an error, never a fallback to some default
// address: the operator must state which mailbox the aliases belong to.
func TestAccountRegisterAliasNeedsAConfiguredBase(t *testing.T) {
	vault := newFakeAccountVault()
	runtime := identityRuntime(t, vault, &fakeAccountMailbox{}, "mailtm", account.IdentityResearcherAlias, "")

	message := runAccountInput(t, runtime, 412, accountToolInput{
		Action: "register", Host: "alias-base.test", Count: 1,
	})
	if !strings.Contains(message, "no base address is configured") {
		t.Fatalf("registration without a base alias = %q, want a configuration error", message)
	}
	if len(vault.accounts) != 0 {
		t.Fatalf("a refused registration persisted %d accounts", len(vault.accounts))
	}
}

const bugcrowdTestBase = "bugdotexe@bugcrowdninja.com"

// familyRuntime builds a runtime with both family bases configured and a task that selected
// one of them.
func familyRuntime(t *testing.T, vault *fakeAccountVault, mailbox account.Mailbox, mode, family string) *accountToolRuntime {
	t.Helper()
	resetAccountRegistrationCoordinatorForTest()
	return &accountToolRuntime{deps: accountToolDependencies{
		now:       time.Now,
		loadVault: func() (accountVault, error) { return vault, nil },
		loadConfig: func() (account.Config, error) {
			// A family-capable runtime needs a usable IMAP backend: register/import refuse
			// an alias against a blank mailbox (see tools_accounts.go).
			return account.Config{
				Provider: "mailtm", IMAPPassword: accountTestPassword,
				IMAPHost: "imap.example.test", IMAPPort: 993, IMAPUser: "researcher@example.test", IMAPTLS: true,
			}, nil
		},
		mailboxFor: func(account.Config) account.Mailbox { return mailbox },
		authorize:  func(context.Context, string, json.RawMessage) acperm.Decision { return acperm.Allowed() },
		identityForTask: func(int64) (string, error) {
			return mode, nil
		},
		researcherAliases: func() (map[string]string, error) {
			return map[string]string{
				account.AliasFamilyHackerOne: aliasTestBase,
				account.AliasFamilyBugcrowd:  bugcrowdTestBase,
			}, nil
		},
		aliasFamilyForTask: func(int64) (string, error) { return family, nil },
	}, vault: vault}
}

// The selected family decides which base is derived from: a Bugcrowd task must never be
// issued a HackerOne address, because that mailbox is not where its mail will land.
func TestAccountRegisterUsesTheSelectedAliasFamily(t *testing.T) {
	vault := newFakeAccountVault()
	runtime := familyRuntime(t, vault, &fakeAccountMailbox{}, account.IdentityResearcherAlias, account.AliasFamilyBugcrowd)

	message := runAccountInput(t, runtime, 412, accountToolInput{
		Action: "register", Host: "bugcrowd-family.test", Count: 1, Roles: []string{"viewer"},
	})
	if message != "" {
		t.Fatalf("bugcrowd registration was refused: %q", message)
	}
	if len(vault.accounts) != 1 {
		t.Fatalf("registered %d accounts, want 1", len(vault.accounts))
	}
	for _, record := range vault.accounts {
		if want := "bugdotexe+task412-viewer-1@bugcrowdninja.com"; record.Email != want {
			t.Fatalf("registered email = %q, want %q", record.Email, want)
		}
		if record.Provider != "imap" {
			t.Fatalf("provider = %q, want imap", record.Provider)
		}
	}
}

// Verification selects its matcher from the account's address: the relay family matches on
// the subject and the relay's sender domain, and leaves the recipient filter off because the
// relay already rewrote To: to this mailbox.
func TestAccountVerifySelectsRelayMatchingForBugcrowd(t *testing.T) {
	const alias = "bugdotexe+task412-viewer-1@bugcrowdninja.com"
	vault := newFakeAccountVault(account.Account{
		ID: "bc-1", Host: "bugcrowd-verify.test", Provider: "imap", Email: alias,
		Status: "pending_verification", CreatedAt: time.Now().Add(-time.Minute),
	})
	mailbox := &fakeAccountMailbox{}
	runtime := familyRuntime(t, vault, mailbox, account.IdentityResearcherAlias, account.AliasFamilyBugcrowd)

	runAccountInput(t, runtime, 412, accountToolInput{Action: "verify", ID: "bc-1"})
	if mailbox.lastRule.To != "" {
		t.Fatalf("relay match kept recipient %q; the relay rewrote To:", mailbox.lastRule.To)
	}
	if mailbox.lastRule.SubjectCarries != alias {
		t.Fatalf("subject carrier = %q, want %q", mailbox.lastRule.SubjectCarries, alias)
	}
	if mailbox.lastRule.FromDomain != "bugcrowdninja.com" {
		t.Fatalf("relay sender domain = %q", mailbox.lastRule.FromDomain)
	}
}

// The HackerOne family keeps exact recipient matching; adding the relay contract must not
// loosen it.
func TestAccountVerifyKeepsExactRecipientForHackerOne(t *testing.T) {
	const alias = "bugdotexe+task412-viewer-1@wearehackerone.com"
	vault := newFakeAccountVault(account.Account{
		ID: "h1-1", Host: "h1-verify.test", Provider: "imap", Email: alias,
		Status: "pending_verification", CreatedAt: time.Now().Add(-time.Minute),
	})
	mailbox := &fakeAccountMailbox{}
	runtime := familyRuntime(t, vault, mailbox, account.IdentityResearcherAlias, account.AliasFamilyHackerOne)

	runAccountInput(t, runtime, 412, accountToolInput{Action: "verify", ID: "h1-1"})
	if mailbox.lastRule.To != alias {
		t.Fatalf("exact recipient = %q, want %q", mailbox.lastRule.To, alias)
	}
	if mailbox.lastRule.SubjectCarries != "" || mailbox.lastRule.FromDomain != "" {
		t.Fatalf("hackerone verify must not use relay matching: %+v", mailbox.lastRule)
	}
}

// The API creates tasks with account_identity=default and nothing in the tool's own output
// used to say the researcher alias existed. plan is the first call a worker makes, so it now
// states the identity the account would get and how to reach the alias.
func TestAccountPlanReportsIdentityAndHowToOptIn(t *testing.T) {
	vault := newFakeAccountVault()
	runtime := familyRuntime(t, vault, &fakeAccountMailbox{}, account.IdentityDefault, "")
	result, err := runtime.dispatch(taskContext(412), accountToolInput{Action: "plan", Host: "plan-identity.test"})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	var body struct {
		TaskIdentity string   `json:"task_identity"`
		Family       string   `json:"researcher_alias_family"`
		Configured   []string `json:"researcher_alias_families_configured"`
		IdentityNote string   `json:"identity_note"`
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &body); err != nil {
		t.Fatalf("plan output is not JSON: %v (%s)", err, result.Flatten())
	}
	if body.TaskIdentity != account.IdentityDefault {
		t.Fatalf("task_identity = %q, want %q", body.TaskIdentity, account.IdentityDefault)
	}
	if len(body.Configured) != 2 {
		t.Fatalf("configured families = %v, want both", body.Configured)
	}
	if !strings.Contains(body.IdentityNote, "researcher_alias_family") {
		t.Fatalf("identity note does not name the opt-in field: %q", body.IdentityNote)
	}
}

// An opted-in task states the family it defaults to.
func TestAccountPlanReportsTheOptedInFamily(t *testing.T) {
	vault := newFakeAccountVault()
	runtime := familyRuntime(t, vault, &fakeAccountMailbox{}, account.IdentityResearcherAlias, account.AliasFamilyBugcrowd)
	result, err := runtime.dispatch(taskContext(412), accountToolInput{Action: "plan", Host: "plan-family.test"})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	var body struct {
		Family       string `json:"researcher_alias_family"`
		IdentityNote string `json:"identity_note"`
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &body); err != nil {
		t.Fatalf("plan output is not JSON: %v", err)
	}
	if body.Family != account.AliasFamilyBugcrowd {
		t.Fatalf("family = %q, want bugcrowd", body.Family)
	}
	if !strings.Contains(body.IdentityNote, "defaults to the bugcrowd researcher alias") {
		t.Fatalf("identity note does not state the task default: %q", body.IdentityNote)
	}
}

// list is the call agents make to learn what mailboxes are available. Inventory alone hid a
// configured alias family whenever no account had used it yet — the live store held 18
// HackerOne aliases and zero Bugcrowd ones, so a Bugcrowd alias existed only in the settings.
// list must therefore describe what can be provisioned, not just what exists.
func TestAccountListReportsConfiguredAliasBackends(t *testing.T) {
	vault := newFakeAccountVault()
	runtime := familyRuntime(t, vault, &fakeAccountMailbox{}, account.IdentityDefault, "")
	result, err := runtime.dispatch(taskContext(412), accountToolInput{Action: "list"})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var body struct {
		Backends struct {
			Default    string   `json:"default"`
			Families   []string `json:"researcher_alias_families"`
			OptInField string   `json:"opt_in_field"`
			Note       string   `json:"note"`
		} `json:"backends"`
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &body); err != nil {
		t.Fatalf("list output is not JSON: %v (%s)", err, result.Flatten())
	}
	if body.Backends.Default != "mail.tm" {
		t.Fatalf("backends.default = %q, want mail.tm", body.Backends.Default)
	}
	if len(body.Backends.Families) != 2 {
		t.Fatalf("backends.researcher_alias_families = %v, want both configured families", body.Backends.Families)
	}
	if body.Backends.OptInField != "researcher_alias_family" {
		t.Fatalf("backends.opt_in_field = %q", body.Backends.OptInField)
	}
	if !strings.Contains(body.Backends.Note, "bugcrowd") {
		t.Fatalf("note does not name the Bugcrowd family: %q", body.Backends.Note)
	}
}

// With no alias configured, list still states the default and does not advertise families.
func TestAccountListReportsOnlyTheDefaultBackendWhenNoneConfigured(t *testing.T) {
	vault := newFakeAccountVault()
	runtime := identityRuntime(t, vault, &fakeAccountMailbox{}, "mailtm", account.IdentityDefault, "")
	result, err := runtime.dispatch(taskContext(412), accountToolInput{Action: "list"})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var body struct {
		Backends struct {
			Families []string `json:"researcher_alias_families"`
			Note     string   `json:"note"`
		} `json:"backends"`
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &body); err != nil {
		t.Fatalf("list output is not JSON: %v", err)
	}
	if len(body.Backends.Families) != 0 {
		t.Fatalf("families = %v, want none", body.Backends.Families)
	}
	if !strings.Contains(body.Backends.Note, "mail.tm") {
		t.Fatalf("note = %q, want the mail.tm default", body.Backends.Note)
	}
}

// The task reported live: created with the Bugcrowd opt-in, yet the agent browsing the store
// offered disposable inboxes because list said nothing about the task's own identity.
func TestAccountListReportsAnOptedInTaskFamily(t *testing.T) {
	vault := newFakeAccountVault()
	runtime := familyRuntime(t, vault, &fakeAccountMailbox{}, account.IdentityResearcherAlias, account.AliasFamilyBugcrowd)
	result, err := runtime.dispatch(taskContext(491), accountToolInput{Action: "list"})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var body struct {
		Task struct {
			Identity string `json:"task_identity"`
			Family   string `json:"researcher_alias_family"`
			Note     string `json:"note"`
		} `json:"task"`
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &body); err != nil {
		t.Fatalf("list output is not JSON: %v (%s)", err, result.Flatten())
	}
	if body.Task.Identity != account.IdentityResearcherAlias || body.Task.Family != account.AliasFamilyBugcrowd {
		t.Fatalf("task identity/family = %q / %q, want researcher_alias / bugcrowd", body.Task.Identity, body.Task.Family)
	}
	if !strings.Contains(body.Task.Note, "defaults to the bugcrowd researcher alias") {
		t.Fatalf("note does not state the task default: %q", body.Task.Note)
	}
	if !strings.Contains(body.Task.Note, "no family needs to be named") {
		t.Fatalf("note does not say registration uses it automatically: %q", body.Task.Note)
	}
}

// email_check used to ignore the account id and always report the configured default
// provider, so a worker asking about an IMAP alias account was told "provider: mailtm" and
// concluded the account was broken. With an id it must check that account's own mailbox.
func TestAccountEmailCheckChecksTheRequestedAccount(t *testing.T) {
	vault := newFakeAccountVault(account.Account{
		ID: "alias-acc", Host: "target.example", Role: "member", Email: "bugdotexe+task9-member-1@wearehackerone.com",
		Provider: "imap", Status: "pending_verification",
	})
	mailbox := &fakeAccountMailbox{checkResult: account.CheckResult{Provider: "imap", OK: true}}
	checkedProvider := ""
	runtime := &accountToolRuntime{deps: accountToolDependencies{
		now:        time.Now,
		loadVault:  func() (accountVault, error) { return vault, nil },
		loadConfig: func() (account.Config, error) { return account.Config{Provider: "mailtm"}, nil },
		mailboxFor: func(cfg account.Config) account.Mailbox {
			checkedProvider = cfg.Provider
			return mailbox
		},
		authorize: func(context.Context, string, json.RawMessage) acperm.Decision { return acperm.Allowed() },
	}, vault: vault}

	result := callAccountTool(t, newObsidraTestAccountTool(runtime.deps), `{"action":"email_check","id":"alias-acc"}`)
	var body map[string]any
	if err := json.Unmarshal([]byte(result.Flatten()), &body); err != nil {
		t.Fatalf("not JSON: %v (%s)", err, result.Flatten())
	}
	if body["provider"] != "imap" || body["scope"] != "account" || body["account_id"] != "alias-acc" {
		t.Fatalf("email_check for an imap account = %v, want provider=imap scope=account account_id", body)
	}
	if checkedProvider != "imap" {
		t.Fatalf("checked provider = %q, want imap (the account's own)", checkedProvider)
	}
}

// Without an id it still proves the configured default mailbox, and says so.
func TestAccountEmailCheckWithoutIDReportsDefaultScope(t *testing.T) {
	vault := newFakeAccountVault()
	mailbox := &fakeAccountMailbox{checkResult: account.CheckResult{Provider: "mailtm", OK: true}}
	coreTool := newAccountToolForTest(vault, mailbox, time.Now)
	result := callAccountTool(t, coreTool, `{"action":"email_check"}`)
	var body map[string]any
	if err := json.Unmarshal([]byte(result.Flatten()), &body); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if body["provider"] != "mailtm" || body["scope"] != "default" {
		t.Fatalf("default email_check = %v, want provider=mailtm scope=default", body)
	}
}

// "verification mail could not be read" is true but useless: a live worker compared it against
// email_check's default provider and concluded the account was misconfigured. The failure must
// name the mailbox, its provider and the window that was waited.
func TestAccountVerifyFailureNamesTheMailboxAndWindow(t *testing.T) {
	vault := newFakeAccountVault(account.Account{
		ID: "alias-none", Host: "target.example", Role: "member", Email: "bugdotexe+task9-member-1@wearehackerone.com",
		Provider: "imap", Status: "pending_verification", CreatedAt: time.Now().Add(-time.Minute),
	})
	mailbox := &fakeAccountMailbox{pollErr: errors.New("no message")}
	coreTool := newAccountToolForTest(vault, mailbox, time.Now)
	result := callAccountTool(t, coreTool, `{"action":"verify","id":"alias-none"}`)
	body := result.Flatten()
	for _, want := range []string{
		"bugdotexe+task9-member-1@wearehackerone.com",
		"provider imap",
		"email_check with id=alias-none",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("verify failure = %q, want it to mention %q", body, want)
		}
	}
}
