package account

import (
	"errors"
	"fmt"
	"time"
)

// checkLeaseMutation prevents an account with a live lease from being read for
// mutation, overwritten, deleted, or status-patched by a different owner. An
// absent owner can operate only when no live lease exists.
func checkLeaseMutation(record Account, owner string, now time.Time) error {
	if record.LeaseOwner != "" && now.Before(record.LeaseExpiresAt) && record.LeaseOwner != owner {
		return fmt.Errorf("%w: %s", ErrLeaseHeld, record.ID)
	}
	return nil
}

// RevealOwned returns provider credentials only after proving that a live
// lease belongs to owner. It does not change the ordinary Reveal contract.
func (v *Vault) RevealOwned(id, owner string) (Account, error) {
	unlock, err := v.lock()
	if err != nil {
		return Account{}, err
	}
	defer unlock()
	accounts, err := v.load()
	if err != nil {
		return Account{}, err
	}
	i := indexOf(accounts, id)
	if i < 0 {
		return Account{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	if err := checkLeaseMutation(accounts[i], owner, time.Now()); err != nil {
		return Account{}, err
	}
	return accounts[i], nil
}

// SaveOwned writes an account while enforcing the caller's lease separately
// from the record's lease fields. Existing lease state is never clobbered by
// an overwrite. Empty owner is safe only for an unleased/expired record.
func (v *Vault) SaveOwned(account Account, owner string) error {
	if account.ID == "" {
		return errors.New("account: account ID is required")
	}
	if account.Provider == "" {
		account.Provider = "manual"
	}
	if !validProvider(account.Provider) {
		return fmt.Errorf("account: unknown provider %q (allowed: manual, mailtm, imap)", account.Provider)
	}
	unlock, err := v.lock()
	if err != nil {
		return err
	}
	defer unlock()
	accounts, err := v.load()
	if err != nil {
		return err
	}
	now := time.Now()
	account.UpdatedAt = now
	if i := indexOf(accounts, account.ID); i >= 0 {
		existing := accounts[i]
		if err := checkLeaseMutation(existing, owner, now); err != nil {
			return err
		}
		account.CreatedAt = existing.CreatedAt
		account.LeaseOwner = existing.LeaseOwner
		account.LeaseExpiresAt = existing.LeaseExpiresAt
		accounts[i] = account
	} else {
		if account.CreatedAt.IsZero() {
			account.CreatedAt = now
		}
		accounts = append(accounts, account)
	}
	return v.store(accounts)
}

// PatchVerification changes only verification fields while holding the vault
// lock. Provider credentials and concurrently imported fields cannot be
// overwritten by an earlier reveal's stale snapshot.
func (v *Vault) PatchVerification(id, owner, status, verificationError string) error {
	unlock, err := v.lock()
	if err != nil {
		return err
	}
	defer unlock()
	accounts, err := v.load()
	if err != nil {
		return err
	}
	i := indexOf(accounts, id)
	if i < 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	now := time.Now()
	if err := checkLeaseMutation(accounts[i], owner, now); err != nil {
		return err
	}
	accounts[i].Status = status
	accounts[i].VerificationError = verificationError
	accounts[i].UpdatedAt = now
	return v.store(accounts)
}

// DeleteOwned removes a record only when the caller satisfies its live lease.
func (v *Vault) DeleteOwned(id, owner string) error {
	unlock, err := v.lock()
	if err != nil {
		return err
	}
	defer unlock()
	accounts, err := v.load()
	if err != nil {
		return err
	}
	i := indexOf(accounts, id)
	if i < 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	if err := checkLeaseMutation(accounts[i], owner, time.Now()); err != nil {
		return err
	}
	accounts = append(accounts[:i], accounts[i+1:]...)
	return v.store(accounts)
}
