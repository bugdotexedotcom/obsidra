---
name: obsidra-test-account
category: tooling
aliases: email, inbox, verification-mail, test-account, mailtm
description: Use the obsidra_test_account tool for protected test accounts and verification mail; plan, register, import, list, verify, email_check and leases, with secrets redacted unless reveal is explicit.
---

# Test accounts and verification mail

The in-product `obsidra_test_account` tool replaces any external agent-email CLI. Do not look for an `agent-email` binary; it is not installed.

## Actions
- `plan` - validate a registration recipe without network access.
- `register` - create up to two accounts for a host from a recipe (approval-gated).
- `import` - attach an existing account (manual, mailtm, imap); credentials stay redacted.
- `list` / `get` - show sanitized accounts.
- `verify` - poll the mailbox and return the verification artifact (approval-gated).
- `email_check` - check a mailbox for the expected message (approval-gated).
- `lease` / `renew_lease` / `release_lease` / `lease_status` - hold accounts for one owner.

## Safe sequence
1. `{"action":"plan","signup_url":"https://target/signup"}` and fix the recipe until the plan is valid.
2. `{"action":"register",...,"max_accounts":1}` then keep the returned account id.
3. `{"action":"verify","id":"<id>","reveal":false}`; read the artifact from the result.
4. Release the lease when done.

## Rules
- Secrets and verification artifacts are redacted unless `reveal:true` is explicit.
- One account per worker at a time; do not create extra inboxes to fix an address mismatch.
- Only for your own test accounts on in-scope programs that allow self-registration.
