package account

import (
	"strings"
	"testing"
)

// The mode stored on a task is the enforcement key: unknown values must be rejected at the
// boundary rather than normalized into a mode no enforcement understands.
func TestNormalizeIdentity(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", IdentityDefault, false},
		{"default", IdentityDefault, false},
		{" default ", IdentityDefault, false},
		{IdentityResearcherAlias, IdentityResearcherAlias, false},
		{"zoho", "", true},
		{"RESEARCHER_ALIAS", "", true},
	}
	for _, tc := range cases {
		got, err := NormalizeIdentity(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("NormalizeIdentity(%q) = %q, want an error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeIdentity(%q) = %q / %v, want %q", tc.in, got, err, tc.want)
		}
	}
}

// The derived address is what makes attribution deterministic: it is per task and per
// account, so two accounts of one task can never share an address in the shared mailbox.
func TestResearcherAliasFor(t *testing.T) {
	cases := []struct {
		name   string
		base   string
		taskID int64
		role   string
		index  int
		want   string
	}{
		{"basic", "bugdotexe@wearehackerone.com", 412, "viewer", 1, "bugdotexe+task412-viewer-1@wearehackerone.com"},
		{"second account", "bugdotexe@wearehackerone.com", 412, "viewer", 2, "bugdotexe+task412-viewer-2@wearehackerone.com"},
		{"role slugged", "bugdotexe@wearehackerone.com", 7, "QA Lead / Read-Only", 1, "bugdotexe+task7-qa-lead-read-only-1@wearehackerone.com"},
		{"empty role keeps an address", "agent@example.test", 1, "", 1, "agent+task1-acct-1@example.test"},
		{"long role truncated", "agent@example.test", 1, strings.Repeat("x", 40), 1, "agent+task1-" + strings.Repeat("x", 24) + "-1@example.test"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResearcherAliasFor(tc.base, tc.taskID, tc.role, tc.index)
			if err != nil {
				t.Fatalf("derive: %v", err)
			}
			if got != tc.want {
				t.Fatalf("derived %q, want %q", got, tc.want)
			}
		})
	}
}

func TestResearcherAliasForRejectsUnusableBases(t *testing.T) {
	cases := []struct {
		name   string
		base   string
		taskID int64
		index  int
	}{
		{"empty base", "", 1, 1},
		{"not an address", "agent.example.test", 1, 1},
		{"trailing at", "agent@", 1, 1},
		{"already tagged", "agent+tag@example.test", 1, 1},
		{"missing task", "agent@example.test", 0, 1},
		{"zero index", "agent@example.test", 1, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := ResearcherAliasFor(tc.base, tc.taskID, "viewer", tc.index); err == nil {
				t.Fatalf("derived %q from an unusable base, want an error", got)
			}
		})
	}
}

func TestAliasFamilies(t *testing.T) {
	cases := []struct {
		in, want string
		err      bool
	}{
		{"", AliasFamilyHackerOne, false},
		{"hackerone", AliasFamilyHackerOne, false},
		{"bugcrowd", AliasFamilyBugcrowd, false},
		{"HackerOne", "", true},
		{"bugcrowd.io", "", true},
	}
	for _, tc := range cases {
		got, err := NormalizeAliasFamily(tc.in)
		if tc.err {
			if err == nil {
				t.Fatalf("NormalizeAliasFamily(%q) = %q, want an error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeAliasFamily(%q) = %q / %v", tc.in, got, err)
		}
	}
}

// Each family derives from its own base, and a family with no base is an error naming it —
// never a fallback to the other family's mailbox.
func TestAliasBaseForFamily(t *testing.T) {
	bases := map[string]string{
		AliasFamilyHackerOne: "bugdotexe@wearehackerone.com",
		AliasFamilyBugcrowd:  "bugdotexe@bugcrowdninja.com",
	}
	for family, want := range bases {
		got, err := AliasBaseForFamily(bases, family)
		if err != nil || got != want {
			t.Fatalf("AliasBaseForFamily(%q) = %q / %v", family, got, err)
		}
	}
	if _, err := AliasBaseForFamily(map[string]string{AliasFamilyHackerOne: "a@b.test"}, AliasFamilyBugcrowd); err == nil {
		t.Fatal("a family with no configured base must error")
	}
}

// The delivery contract is a property of the family: Bugcrowd's relay rewrites the
// recipient, HackerOne's does not.
func TestRelayDeliveryContract(t *testing.T) {
	if !RelayRewritesRecipient(AliasFamilyBugcrowd) {
		t.Fatal("bugcrowd must be treated as a recipient-rewriting relay")
	}
	if RelayRewritesRecipient(AliasFamilyHackerOne) {
		t.Fatal("hackerone must keep exact recipient matching")
	}
	bases := map[string]string{
		AliasFamilyHackerOne: "bugdotexe@wearehackerone.com",
		AliasFamilyBugcrowd:  "bugdotexe@bugcrowdninja.com",
	}
	for address, want := range map[string]string{
		"bugdotexe+task7-viewer-1@wearehackerone.com": AliasFamilyHackerOne,
		"bugdotexe+task7-viewer-1@bugcrowdninja.com":  AliasFamilyBugcrowd,
	} {
		got, err := FamilyForAlias(bases, address)
		if err != nil || got != want {
			t.Fatalf("FamilyForAlias(%q) = %q / %v, want %q", address, got, err, want)
		}
	}
	if _, err := FamilyForAlias(bases, "someone@elsewhere.test"); err == nil {
		t.Fatal("an address outside every configured base must not resolve to a family")
	}
	domain, err := RelaySenderDomain("bugdotexe@bugcrowdninja.com")
	if err != nil || domain != "bugcrowdninja.com" {
		t.Fatalf("relay sender domain = %q / %v", domain, err)
	}
}
