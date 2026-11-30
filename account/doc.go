// Package account provides protected local test-account storage, mail.tm and
// mandatory-TLS IMAP mailbox adapters, and conservative verification extraction.
//
// DefaultPaths places the vault at ~/.obsidra/test_accounts.json and provider
// configuration at ~/.obsidra/test-email.env, outside the workspace and
// PostgreSQL. Vault writes are atomic, use process and file locking, and retain
// mode 0600. LoadConfig accepts only manual, mailtm, and imap providers; real
// environment variables override non-empty file values.
//
// Account and Config deliberately redact passwords and provider tokens from
// formatting and JSON. List, Acquire, and the other public lease operations
// return PublicAccount values. Reveal is the explicit operation for retrieving
// a complete Account.
//
// Mailbox.Poll selects mail by exact case-insensitive recipient, subject, and
// message time before returning one message. ExtractVerification does no I/O:
// it returns only a selected HTTP(S) verification link or OTP with minimal
// metadata, rejects ambiguous or unsafe candidates, and never follows a link,
// redirect, tracking wrapper, or HTML navigation.
package account
