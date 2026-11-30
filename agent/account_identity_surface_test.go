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

// withTestAccountIdentity installs the task-identity provider the server wires in, so the
// prompt and tool paths can be exercised as a real opted-in run sees them.
func withTestAccountIdentity(t *testing.T, mode, family string, identityErr error) {
	t.Helper()
	prevIdentity, prevFamily := AccountIdentityForTask, AccountAliasFamilyForTask
	AccountIdentityForTask = func(int64) (string, error) { return mode, identityErr }
	AccountAliasFamilyForTask = func(int64) (string, error) { return family, nil }
	t.Cleanup(func() {
		AccountIdentityForTask, AccountAliasFamilyForTask = prevIdentity, prevFamily
	})
}

// The live regression: task 1940 was created with account_identity=researcher_alias and
// family=hackerone and ran 16 worker intents. Nothing in the worker prompt said so, so no
// worker ever had a reason to open obsidra_test_account and the alias went unused. The
// prompt the worker is actually launched with must state the task's opted-in identity.
func TestWorkerPromptStatesTheOptedInResearcherAlias(t *testing.T) {
	withTestAccountIdentity(t, account.IdentityResearcherAlias, account.AliasFamilyHackerOne, nil)

	sys := workerSystemForTask(1940, "", "", "/data", "/work")
	for _, want := range []string{
		"Test-account identity for this task",
		"researcher alias (hackerone)",
		"do not pass `researcher_alias_family`",
		"never type the address yourself",
	} {
		if !strings.Contains(sys, want) {
			t.Fatalf("worker prompt for an opted-in task is missing %q", want)
		}
	}
	// The block is added by the task-aware seam, not by the role body: a run that calls the
	// raw workerSystem keeps the opt-in invisible, which is exactly how it was missed.
	if strings.Contains(workerSystem("", "", "/data", "/work"), "Test-account identity for this task") {
		t.Fatal("identity block leaked into the role-only prompt; the seam is not what adds it")
	}
}

// The planner decides whether an account is needed at all, so the opt-in has to be visible
// there too — that is where "we have no credentials from HackerOne" was concluded while the
// task was in fact armed for the alias.
func TestPlannerPromptStatesTheOptedInResearcherAlias(t *testing.T) {
	withTestAccountIdentity(t, account.IdentityResearcherAlias, account.AliasFamilyBugcrowd, nil)

	sys := plannerSystemForTask(1940, "goal", "/data", "/work")
	if !strings.Contains(sys, "researcher alias (bugcrowd)") {
		t.Fatalf("planner prompt for an opted-in task does not state the family: %q", sys)
	}
}

// A default-task prompt must stay byte-identical: the identity block is opt-in information,
// not a size tax on every run.
func TestPromptOmitsTheIdentityBlockForDefaultAndUnknownTasks(t *testing.T) {
	withTestAccountIdentity(t, account.IdentityDefault, account.AliasFamilyHackerOne, nil)
	if got, plain := workerSystemForTask(1940, "", "", "/data", "/work"), workerSystem("", "", "/data", "/work"); got != plain {
		t.Fatal("default-identity worker prompt gained an identity block")
	}
	if got, plain := plannerSystemForTask(1940, "goal", "/data", "/work"), plannerSystem("goal", "/data", "/work"); got != plain {
		t.Fatal("default-identity planner prompt gained an identity block")
	}
	// No task id (tests, bare tool sets) → same silent behavior.
	if got, plain := workerSystemForTask(0, "", "", "/data", "/work"), workerSystem("", "", "/data", "/work"); got != plain {
		t.Fatal("worker prompt without a task gained an identity block")
	}
}

// The block must fail closed: a store error or an unrecognized mode renders nothing rather
// than telling the agent it is opted in when the store would not confirm it.
func TestIdentityBlockFailsClosed(t *testing.T) {
	withTestAccountIdentity(t, account.IdentityResearcherAlias, account.AliasFamilyHackerOne, errors.New("db down"))
	if block := testAccountIdentityBlock(1940); block != "" {
		t.Fatalf("identity read error produced a block: %q", block)
	}
	withTestAccountIdentity(t, "not-a-mode", account.AliasFamilyHackerOne, nil)
	if block := testAccountIdentityBlock(1940); block != "" {
		t.Fatalf("unknown identity mode produced a block: %q", block)
	}
}

// Second live defect: the alias mailbox was blank (IMAP host/user/TLS unset) while the task
// was still opted in, so an attempted alias registration returned only "test inbox creation
// failed: provider error". The refusal must name the missing setting and must not save a
// half-provisioned alias account.
func TestResearcherAliasRegisterRefusesAnUnconfiguredMailbox(t *testing.T) {
	resetAccountRegistrationCoordinatorForTest()
	vault := newFakeAccountVault()
	runtime := &accountToolRuntime{deps: accountToolDependencies{
		now:       time.Now,
		loadVault: func() (accountVault, error) { return vault, nil },
		loadConfig: func() (account.Config, error) {
			// The live instance's layering: disposable provider selected, alias bases set,
			// IMAP fields blank except a stale password.
			return account.Config{Provider: "mailtm", IMAPPassword: accountTestPassword}, nil
		},
		mailboxFor: func(account.Config) account.Mailbox { return &fakeAccountMailbox{} },
		authorize:  func(context.Context, string, json.RawMessage) acperm.Decision { return acperm.Allowed() },
		identityForTask: func(int64) (string, error) {
			return account.IdentityResearcherAlias, nil
		},
		aliasFamilyForTask: func(int64) (string, error) { return account.AliasFamilyHackerOne, nil },
		researcherAliases: func() (map[string]string, error) {
			return map[string]string{account.AliasFamilyHackerOne: aliasTestBase}, nil
		},
	}, vault: vault}

	message := runAccountInput(t, runtime, 1940, accountToolInput{
		Action: "register", Host: "cert.portal.vipprefered.com", Count: 1, Roles: []string{"patron"},
	})
	if !strings.Contains(message, "researcher alias mailbox is not configured") {
		t.Fatalf("register against an unconfigured alias mailbox = %q, want a named configuration refusal", message)
	}
	if !strings.Contains(message, "IMAP") {
		t.Fatalf("refusal does not name the backend setting: %q", message)
	}
	if len(vault.accounts) != 0 {
		t.Fatalf("a dead alias mailbox still saved %d account(s)", len(vault.accounts))
	}
}

// The plan reply for an opted-in task claimed both "defaults to the researcher alias" and
// "accounts use disposable mail.tm inboxes". One of those is the resolved default; the other
// is not, and a worker reading both cannot tell which address it will get.
func TestTaskAliasSummaryDoesNotClaimDisposableInboxesForAnOptedInTask(t *testing.T) {
	runtime := &accountToolRuntime{deps: accountToolDependencies{
		identityForTask:    func(int64) (string, error) { return account.IdentityResearcherAlias, nil },
		aliasFamilyForTask: func(int64) (string, error) { return account.AliasFamilyHackerOne, nil },
		researcherAliases: func() (map[string]string, error) {
			return map[string]string{account.AliasFamilyHackerOne: aliasTestBase}, nil
		},
	}}
	summary := runtime.taskAliasSummary(taskContext(1940))
	note, _ := summary["note"].(string)
	if !strings.Contains(note, "defaults to the hackerone researcher alias") {
		t.Fatalf("note does not state the task default: %q", note)
	}
	if strings.Contains(note, "disposable mail.tm") || strings.Contains(note, "pass researcher_alias_family") {
		t.Fatalf("note contradicts the opted-in default: %q", note)
	}
}

// --- Bugcrowd family parity -------------------------------------------------
//
// The identity/alias machinery is family-generic, but Bugcrowd has its own delivery
// contract: its forward bot rewrites To: and carries the alias only in the subject. The
// prompt must say so for a Bugcrowd task, and verification must never silently fall back to
// exact-recipient matching — that contract cannot match relayed mail, so its failure reads as
// "no verification mail" (a configuration conclusion) instead of an unusable alias.
func withResearcherAliasProvider(t *testing.T, provider func() (map[string]string, error)) {
	t.Helper()
	prev := AccountResearcherAliases
	AccountResearcherAliases = provider
	t.Cleanup(func() { AccountResearcherAliases = prev })
}

func TestWorkerPromptForBugcrowdStatesTheRelayContract(t *testing.T) {
	withTestAccountIdentity(t, account.IdentityResearcherAlias, account.AliasFamilyBugcrowd, nil)

	block := testAccountIdentityBlock(1940)
	for _, want := range []string{"researcher alias (bugcrowd)", "rewrites the recipient", "subject"} {
		if !strings.Contains(block, want) {
			t.Fatalf("bugcrowd identity block is missing %q: %q", want, block)
		}
	}
	// The HackerOne contract keeps exact recipient matching, so it must not get the relay note.
	withTestAccountIdentity(t, account.IdentityResearcherAlias, account.AliasFamilyHackerOne, nil)
	if strings.Contains(testAccountIdentityBlock(1940), "rewrites the recipient") {
		t.Fatal("hackerone identity block carries the bugcrowd relay note")
	}
}

// bugcrowdVerifyRuntime is a wired runtime (alias provider installed, like the server does)
// holding one Bugcrowd relay account.
func bugcrowdVerifyRuntime(vault *fakeAccountVault, mailbox *fakeAccountMailbox, aliases func() (map[string]string, error)) *accountToolRuntime {
	return &accountToolRuntime{deps: accountToolDependencies{
		now:       time.Now,
		loadVault: func() (accountVault, error) { return vault, nil },
		loadConfig: func() (account.Config, error) {
			return account.Config{Provider: "imap", IMAPPassword: accountTestPassword}, nil
		},
		mailboxFor:         func(account.Config) account.Mailbox { return mailbox },
		authorize:          func(context.Context, string, json.RawMessage) acperm.Decision { return acperm.Allowed() },
		researcherAliases:  aliases,
		aliasFamilyForTask: func(int64) (string, error) { return account.AliasFamilyBugcrowd, nil },
	}}
}

func TestBugcrowdVerifyNeverFallsBackToExactRecipientMatching(t *testing.T) {
	record := account.Account{
		ID: "bc", Host: "app.example.test", Provider: "imap",
		Email: "bugdotexe+task1940-viewer-1@bugcrowdninja.com", Status: "pending_verification",
		CreatedAt: time.Now(),
	}

	// The family map cannot be read on a wired instance: refuse instead of verifying a relay
	// account with a recipient filter that can never match its mail.
	withResearcherAliasProvider(t, func() (map[string]string, error) { return nil, errors.New("settings read failed") })
	mailbox := &fakeAccountMailbox{msg: account.Message{ID: "m", Text: "Your code is 123456"}}
	r := bugcrowdVerifyRuntime(newFakeAccountVault(record), mailbox, func() (map[string]string, error) {
		return nil, errors.New("settings read failed")
	})
	if msg := runAccountInput(t, r, 1940, accountToolInput{Action: "verify", ID: "bc"}); !strings.Contains(msg, "delivery contract") {
		t.Fatalf("verify with unreadable alias families = %q, want a refused delivery contract", msg)
	}
	if mailbox.pollCalls != 0 {
		t.Fatalf("verify polled the mailbox %d time(s) without a delivery contract", mailbox.pollCalls)
	}

	// The address belongs to no configured family (its base was removed or changed): there is
	// no contract to infer, so guessing one is refused too.
	withResearcherAliasProvider(t, func() (map[string]string, error) {
		return map[string]string{account.AliasFamilyHackerOne: "bugdotexe@wearehackerone.com"}, nil
	})
	mailbox = &fakeAccountMailbox{msg: account.Message{ID: "m", Text: "Your code is 123456"}}
	r = bugcrowdVerifyRuntime(newFakeAccountVault(record), mailbox, func() (map[string]string, error) {
		return map[string]string{account.AliasFamilyHackerOne: "bugdotexe@wearehackerone.com"}, nil
	})
	if msg := runAccountInput(t, r, 1940, accountToolInput{Action: "verify", ID: "bc"}); !strings.Contains(msg, "does not belong") {
		t.Fatalf("verify for an address outside every family = %q, want a refusal", msg)
	}
	if mailbox.pollCalls != 0 {
		t.Fatalf("verify polled the mailbox for an unowned alias address")
	}
}

// The wrapper that refuses a Bugcrowd registration against a blank mailbox is the same code
// path the HackerOne case uses; assert the family is carried into the derived address so the
// split can't silently regress to HackerOne.
func TestBugcrowdRegisterDerivesFromTheBugcrowdBase(t *testing.T) {
	resetAccountRegistrationCoordinatorForTest()
	vault := newFakeAccountVault()
	mailbox := &fakeAccountMailbox{}
	runtime := familyRuntime(t, vault, mailbox, account.IdentityResearcherAlias, account.AliasFamilyBugcrowd)

	if msg := runAccountInput(t, runtime, 1940, accountToolInput{Action: "register", Host: "app.example.test", Count: 1, Roles: []string{"viewer"}}); msg != "" {
		t.Fatalf("bugcrowd register: %s", msg)
	}
	for _, record := range vault.accounts {
		if want := "bugdotexe+task1940-viewer-1@bugcrowdninja.com"; record.Email != want {
			t.Fatalf("bugcrowd-derived address = %q, want %q", record.Email, want)
		}
	}
}
