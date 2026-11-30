package account

import (
	"errors"
	"fmt"
	"strings"
)

// Test-account identity modes. A task carries exactly one, fixed when the task is
// created: the default keeps the disposable mail.tm provider, and the researcher alias
// mode is the explicit per-task opt-in for programs that require the researcher's
// platform address (HackerOne or Bugcrowd alias). Keeping the mode on the task — not on
// the provider configuration and not on the model's judgement — is what makes it
// enforceable: the account tool can refuse the alias provider for any task that was
// never opted in.
const (
	IdentityDefault         = "default"
	IdentityResearcherAlias = "researcher_alias"
)

// maxAliasLength bounds a derived address to the RFC 5321 path limit, so an absurd role
// name is rejected at derivation instead of becoming an address no service accepts.
const maxAliasLength = 254

// NormalizeIdentity maps the empty string to the default mode and rejects unknown modes,
// so an API payload can never store a mode that no enforcement understands.
func NormalizeIdentity(mode string) (string, error) {
	switch strings.TrimSpace(mode) {
	case "", IdentityDefault:
		return IdentityDefault, nil
	case IdentityResearcherAlias:
		return IdentityResearcherAlias, nil
	default:
		return "", fmt.Errorf("account: unknown test-account identity %q (allowed: %s, %s)", mode, IdentityDefault, IdentityResearcherAlias)
	}
}

// ResearcherAliasFor derives the address for one account of a task from the configured
// base alias. The address is server-derived rather than model-chosen for two reasons: a
// model-typed address is a silent typo class, and two accounts of the same task must never
// share one address or the poller cannot tell their verification mail apart.
//
// The tag is task-scoped, so every task's accounts are distinguishable in one shared
// mailbox: base "bugdotexe@wearehackerone.com", task 412, role "viewer", index 1 derives
// "bugdotexe+task412-viewer-1@wearehackerone.com".
func ResearcherAliasFor(base string, taskID int64, role string, index int) (string, error) {
	base = strings.TrimSpace(base)
	if base == "" {
		return "", errors.New("account: the researcher alias base is not configured")
	}
	if taskID <= 0 {
		return "", errors.New("account: a task id is required to derive a researcher alias")
	}
	if index < 1 {
		return "", fmt.Errorf("account: researcher alias index must be positive, got %d", index)
	}
	at := strings.LastIndex(base, "@")
	if at <= 0 || at == len(base)-1 {
		return "", fmt.Errorf("account: researcher alias base %q is not an address", base)
	}
	local, domain := base[:at], base[at+1:]
	if strings.ContainsAny(local, " \t+") || strings.ContainsAny(domain, " \t@") {
		// A base that already carries a tag would produce an ambiguous address, and the
		// poller matches the whole recipient exactly.
		return "", fmt.Errorf("account: researcher alias base %q must be an untagged address", base)
	}

	derived := fmt.Sprintf("%s+task%d-%s-%d@%s", local, taskID, aliasRoleSlug(role), index, domain)
	if len(derived) > maxAliasLength {
		return "", fmt.Errorf("account: derived researcher alias is %d characters, limit %d", len(derived), maxAliasLength)
	}
	return derived, nil
}

// aliasRoleSlug keeps a role name usable as an address tag: lowercase, alphanumerics
// only, collapsed separators. An empty or unusable role becomes "acct" so the address
// stays derivable rather than failing on cosmetics.
func aliasRoleSlug(role string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(role)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		case !lastDash && b.Len() > 0:
			b.WriteByte('-')
			lastDash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		return "acct"
	}
	// Keep the tag short enough to leave room for the task tag and the domain.
	if len(slug) > 24 {
		slug = strings.Trim(slug[:24], "-")
	}
	return slug
}

// Alias families. A task opts into ONE family; each family has its own base address and its
// own delivery contract. They differ in a way the poller must respect: HackerOne's alias
// arrives with the alias intact in To:, while Bugcrowd's forward-bot rewrites To: to the
// destination mailbox and leaves the alias only in the subject.
const (
	AliasFamilyHackerOne = "hackerone"
	AliasFamilyBugcrowd  = "bugcrowd"
)

// aliasFamilies is the deterministic order used for lookup and error messages.
var aliasFamilies = []string{AliasFamilyHackerOne, AliasFamilyBugcrowd}

// NormalizeAliasFamily maps the empty string to the HackerOne family (the default that
// predates families) and rejects anything unknown, so a payload cannot select a family no
// delivery contract describes.
func NormalizeAliasFamily(family string) (string, error) {
	switch strings.TrimSpace(family) {
	case "", AliasFamilyHackerOne:
		return AliasFamilyHackerOne, nil
	case AliasFamilyBugcrowd:
		return AliasFamilyBugcrowd, nil
	default:
		return "", fmt.Errorf("account: unknown researcher alias family %q (allowed: %s, %s)", family, AliasFamilyHackerOne, AliasFamilyBugcrowd)
	}
}

// AliasBaseForFamily returns the configured base address for a family. A family with no
// configured base is an error at the point of use, never a fallback to another family:
// deriving from the wrong base would send a task's accounts to a mailbox it does not own.
func AliasBaseForFamily(bases map[string]string, family string) (string, error) {
	normalized, err := NormalizeAliasFamily(family)
	if err != nil {
		return "", err
	}
	base := strings.TrimSpace(bases[normalized])
	if base == "" {
		return "", fmt.Errorf("account: no base address is configured for the %s researcher alias", normalized)
	}
	return base, nil
}

// RelayRewritesRecipient reports whether this family's mail arrives with To: replaced by the
// destination mailbox. The poller then matches the alias in the subject and the relay's own
// sender domain instead of the recipient address.
func RelayRewritesRecipient(family string) bool {
	return strings.TrimSpace(family) == AliasFamilyBugcrowd
}

// FamilyForAlias reports which configured family owns an address, by domain. Verification
// needs it per account — an account's stored address says which delivery contract applies,
// so the matcher does not have to trust a flag the caller could get wrong.
func FamilyForAlias(bases map[string]string, address string) (string, error) {
	at := strings.LastIndex(strings.TrimSpace(address), "@")
	if at <= 0 || at == len(address)-1 {
		return "", fmt.Errorf("account: %q is not an address", address)
	}
	domain := strings.ToLower(address[at+1:])
	for _, family := range aliasFamilies {
		base := strings.TrimSpace(bases[family])
		b := strings.LastIndex(base, "@")
		if b <= 0 || b == len(base)-1 {
			continue
		}
		if strings.ToLower(base[b+1:]) == domain {
			return family, nil
		}
	}
	return "", fmt.Errorf("account: no configured researcher alias matches the domain of %q", address)
}

// RelaySenderDomain returns the domain mail from this family's relay arrives from, which is
// the base address's own domain.
func RelaySenderDomain(base string) (string, error) {
	at := strings.LastIndex(strings.TrimSpace(base), "@")
	if at <= 0 || at == len(base)-1 {
		return "", fmt.Errorf("account: %q is not an address", base)
	}
	return base[at+1:], nil
}
