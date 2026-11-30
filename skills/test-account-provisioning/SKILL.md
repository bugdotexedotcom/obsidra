---
name: test-account-provisioning
category: methodology
description: Use when authorized testing needs bounded local test-account records, mail.tm or TLS IMAP verification mail, explicit credential disclosure, or owner-scoped account leases through obsidra_test_account
depends_on: [auth-matrix-systematic, blackbox-web-no-credentials]
---

# Test Account Provisioning

`obsidra_test_account` manages local test-account records and verification mail for authorized testing. It creates credentials and protected local records, provisions mail.tm inboxes or validates an existing IMAP mailbox, polls for matching mail, extracts a verification link or OTP, and coordinates local account leases.

The tool does not submit a target signup form, execute registration recipes, fetch an extracted verification link, follow redirects, or prove that a target accepted verification. `verify` marks only the local record `verified` after safe extraction. Use the program-authorized application workflow separately when target-side registration or confirmation is required.

The built-in catalog contains the tool with zero default agent bindings. Enable it and explicitly bind the required agent before runtime use. Missing bindings leave it absent from `ToolResolve` results.

## Preconditions

1. Use only test accounts and targets allowed by the engagement rules.
2. Configure `~/.obsidra/test-email.env` as a 0600 file outside the browsable workspace. Real, non-empty environment values override file values.
3. Treat `register`, `import`, `delete`, `verify`, and `email_check` as sensitive actions. Each requires an independent engagement authorization decision at execution. Missing or denied authorization fails closed, and tool input or a bypass permission mode cannot self-authorize it.
4. Keep the vault at `~/.obsidra/test_accounts.json`. It is file-backed, mode 0600, outside PostgreSQL, and separate from asset authentication data and MCP environment variables.

## Provider Configuration

Set exactly one supported provider with `OBSIDRA_TEST_EMAIL_PROVIDER`:

- `manual` is the default when the file does not select a provider. Registration requires an `email` and stores a local record without creating a provider inbox.
- `mailtm` creates a disposable inbox through mail.tm. Optional `OBSIDRA_MAILTM_BASE` overrides the default `https://api.mail.tm`; optional `OBSIDRA_MAILTM_DOMAIN` pins the domain, otherwise the first active provider domain is used.
- `imap` uses an existing mailbox. Set `OBSIDRA_IMAP_HOST`, `OBSIDRA_IMAP_USER`, `OBSIDRA_IMAP_PASSWORD`, and `OBSIDRA_IMAP_TLS=true`. `OBSIDRA_IMAP_PORT` is optional and defaults to 993. Only implicit TLS is supported; false or absent TLS configuration fails before authentication.

No other provider names are accepted.

## Actions

All actions take a JSON object with the required `action` field.

| Action | Implemented behavior |
| --- | --- |
| `plan` | Canonicalizes `host` or derives it from an absolute HTTP(S) `signup_url`, validates the requested count, and structurally counts optional `recipe.steps`. It returns `network_requests:0` and does not load the vault, load provider configuration, or construct a mailbox. |
| `register` | Generates account IDs and passwords, assigns roles, creates or validates the configured mailbox, and saves public-status local records. At most 2 accounts per call, 8 per canonical target, with a 60-second per-target cooldown shared by reconstructed tool instances. It does not contact the target signup endpoint. |
| `import` | Saves a supplied local account record. `provider` defaults to `manual`; provider credentials accepted here are never returned by the import result. |
| `list` | Returns `PublicAccount` records, optionally filtered by canonical host. Passwords and provider tokens are structurally absent. |
| `get` | Returns one public account by `id`. `reveal=true` is the explicit disclosure path for its stored password and provider token. |
| `verify` | Reads provider credentials internally, polls the account mailbox, and safely extracts one link or OTP. The default result returns only the artifact kind. `reveal=true` also returns the selected artifact value and source message ID. No verification URL is requested. |
| `delete` | Deletes only the local vault record. It does not delete a target account or mailbox. |
| `email_check` | For mail.tm, creates and deletes a self-test inbox. For IMAP, connects, authenticates, examines INBOX, and logs out. Tool output uses fixed safe text rather than provider-controlled details. |
| `lease` | Acquires selected `id`, `ids`, or `account_ids`, or selects up to `slots` eligible public accounts for `owner` and optional `host`. Default `slots` is 1. |
| `renew_lease` | Renews explicitly selected leases owned by `owner`, or selects that owner's leases with optional host filtering. |
| `release_lease` | Releases explicitly selected leases owned by `owner`, or selects that owner's leases with optional host filtering. |
| `lease_status` | Lists live public lease records with optional `owner` and canonical-host filters. |

Lease TTL defaults to 300 seconds. Set `lease_ttl_s`, or its alias `ttl_seconds`, to a positive duration in seconds. Renewal and release enforce ownership and report partial multi-ID outcomes with public IDs and safe error messages.

For `verify`, optional controls are `subject_contains`, `link_regex`, RFC3339 `since`, `timeout_seconds` (default 30), and `poll_interval_ms` (default 1000). The default earliest message time is account creation, falling back to the preceding 24 hours when the record has no creation timestamp. Matching uses the account's exact email address, case-insensitively.

`link_regex` is a full-URL allowlist expression passed unchanged to extraction. Link candidates are normalized and matched as complete URLs, not accepted as substrings of hostile lookalikes. Only HTTP(S) links are eligible. Distinct matching links or OTPs are rejected as ambiguous instead of guessed. Raw mailbox bodies are not returned by the tool.

## Examples

Plan two local account records without network access:

```json
{
  "action": "plan",
  "signup_url": "https://target.example/register",
  "max_accounts": 2,
  "roles": ["viewer", "editor"]
}
```

Provision two local mail.tm-backed records after explicit engagement approval:

```json
{
  "action": "register",
  "host": "target.example",
  "max_accounts": 2,
  "roles": ["viewer", "editor"]
}
```

Extract and explicitly reveal one approved verification link without fetching it:

```json
{
  "action": "verify",
  "id": "stored-account-id",
  "link_regex": "https://target\\.example/verify\\?token=[A-Za-z0-9_-]+",
  "reveal": true
}
```

## Safety and Output Rules

- Reveal is opt-in. Ordinary plan, registration, import, list, get, verification, email-check, and lease results do not serialize account passwords, provider tokens, OTPs, or extracted links. Registration is the exception only when `reveal=true` explicitly requests the newly created credentials.
- Public account JSON, account formatting, and provider configuration JSON redact secret fields. Provider and vault failures cross the tool boundary as fixed English messages, not upstream response bodies.
- A failure partway through registration or multi-ID lease work returns structured partial results identifying only completed public IDs and safe error details. Do not interpret a partial result as full completion.
- Treat `verified` as local extraction state. Confirm target-side state through the authorized application workflow when needed.
- Never move vault credentials into prompts, ordinary traffic, reports, workspace evidence, `assets.auth`, or MCP environment variables.
