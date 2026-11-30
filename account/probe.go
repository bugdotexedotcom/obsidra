package account

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// probeTimeout bounds a configuration probe: dial, TLS, authentication and one command
// round trip. It is deliberately shorter than a working poll so a typo in the settings
// card fails in seconds instead of hanging the request.
const probeTimeout = 10 * time.Second

// Probe proves a test-email configuration actually works, without retaining anything it
// creates. It is the "Test" button behind the settings card: the same provider code the
// account tool uses, with a short budget. The detail string is operator-facing and never
// contains the password.
func Probe(ctx context.Context, cfg Config) (detail string, err error) {
	if !validProvider(cfg.Provider) {
		return "", fmt.Errorf("account: unknown provider %q (allowed: manual, mailtm, imap)", cfg.Provider)
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	switch cfg.Provider {
	case "manual":
		return "", errors.New("manual accounts have no mailbox provider to test")
	case "imap":
		// A generic IMAP account already exists: CreateInbox here only logs in,
		// examines INBOX and logs out, which is exactly the proof wanted.
		box := NewIMAP(cfg, nil)
		if _, err := box.CreateInbox(ctx, Account{Host: cfg.IMAPHost}); err != nil {
			return "", err
		}
		return "logged in to INBOX as " + cfg.IMAPUser, nil
	case "mailtm":
		box := NewMailTM(cfg, nil)
		result, err := box.EmailCheck(ctx)
		if err != nil {
			return "", err
		}
		if !result.OK {
			return "", fmt.Errorf("mail.tm: %s", result.Detail)
		}
		return result.Detail, nil
	}
	return "", fmt.Errorf("account: provider %q cannot be probed", cfg.Provider)
}
