// Package account implements the protected test-account vault and the
// test-email configuration used by account provisioning. Secrets are stored
// in a 0600 file outside the workspace and outside PostgreSQL; list and
// formatting surfaces never expose them.
package account

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"
)

// Account is the full test-account record, including secrets. It is returned
// only by Vault.Reveal; every other surface uses PublicAccount. String,
// GoString and MarshalJSON are redacted so a stray print, a panic payload or
// a json.Marshal cannot leak Password or ProviderToken. The vault persists
// secrets through an internal type, not through Account's JSON form.
type Account struct {
	ID                 string    `json:"id"`
	Host               string    `json:"host"`
	Role               string    `json:"role"`
	Email              string    `json:"email"`
	Password           string    `json:"password"`
	Status             string    `json:"status"`
	Provider           string    `json:"provider"`
	ProviderAccountID  string    `json:"provider_account_id"`
	ProviderToken      string    `json:"provider_token"`
	SessionCookie      string    `json:"session_cookie,omitempty"`
	SessionAuthHeader  string    `json:"session_auth_header,omitempty"`
	SessionCSRFToken   string    `json:"session_csrf_token,omitempty"`
	SessionLoginRecipe string    `json:"session_login_recipe,omitempty"`
	SessionVerifiedAt  time.Time `json:"session_verified_at,omitempty"`
	VerificationError  string    `json:"verification_error"`
	TaskID             int64     `json:"task_id"`
	CreatedBy          string    `json:"created_by"`
	LeaseOwner         string    `json:"lease_owner"`
	LeaseExpiresAt     time.Time `json:"lease_expires_at"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// PublicAccount is Account with the secrets structurally removed; it is the
// only shape Vault.List and Vault.Acquire return.
type PublicAccount struct {
	ID                 string    `json:"id"`
	Host               string    `json:"host"`
	Role               string    `json:"role"`
	Email              string    `json:"email"`
	Status             string    `json:"status"`
	Provider           string    `json:"provider"`
	HasLiveSession     bool      `json:"has_live_session,omitempty"`
	SessionLoginRecipe string    `json:"session_login_recipe,omitempty"`
	SessionVerifiedAt  time.Time `json:"session_verified_at,omitempty"`
	VerificationError  string    `json:"verification_error"`
	TaskID             int64     `json:"task_id"`
	CreatedBy          string    `json:"created_by"`
	LeaseOwner         string    `json:"lease_owner"`
	LeaseExpiresAt     time.Time `json:"lease_expires_at"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// Public strips the secret fields for list and display surfaces.
func (a Account) Public() PublicAccount {
	return PublicAccount{
		ID:                 a.ID,
		Host:               a.Host,
		Role:               a.Role,
		Email:              a.Email,
		Status:             a.Status,
		Provider:           a.Provider,
		HasLiveSession:     strings.TrimSpace(a.SessionCookie) != "" || strings.TrimSpace(a.SessionAuthHeader) != "" || strings.TrimSpace(a.SessionCSRFToken) != "",
		SessionLoginRecipe: a.SessionLoginRecipe,
		SessionVerifiedAt:  a.SessionVerifiedAt,
		VerificationError:  a.VerificationError,
		TaskID:             a.TaskID,
		CreatedBy:          a.CreatedBy,
		LeaseOwner:         a.LeaseOwner,
		LeaseExpiresAt:     a.LeaseExpiresAt,
		CreatedAt:          a.CreatedAt,
		UpdatedAt:          a.UpdatedAt,
	}
}

// Field classifications for the redacting serializers. Every field of the
// type must appear in exactly one map: a field that is classified neither as
// secret nor as public fails serialization loudly, so a newly added field
// cannot leak by omission.
var (
	accountSecretFields = map[string]bool{
		"Password":          true,
		"ProviderToken":     true,
		"SessionCookie":     true,
		"SessionAuthHeader": true,
		"SessionCSRFToken":  true,
	}
	accountPublicFields = map[string]bool{
		"ID": true, "Host": true, "Role": true, "Email": true,
		"Status": true, "Provider": true, "ProviderAccountID": true,
		"SessionLoginRecipe": true, "SessionVerifiedAt": true,
		"VerificationError": true, "TaskID": true, "CreatedBy": true,
		"LeaseOwner": true, "LeaseExpiresAt": true,
		"CreatedAt": true, "UpdatedAt": true,
	}
	publicAccountFields = map[string]bool{
		"ID": true, "Host": true, "Role": true, "Email": true,
		"Status": true, "Provider": true,
		"HasLiveSession": true, "SessionLoginRecipe": true, "SessionVerifiedAt": true,
		"VerificationError": true, "TaskID": true, "CreatedBy": true,
		"LeaseOwner": true, "LeaseExpiresAt": true,
		"CreatedAt": true, "UpdatedAt": true,
	}
	noSecretFields = map[string]bool{}
)

// marshalRedacted serializes only classified-public struct fields, omitting
// classified secrets entirely (no key, no hint). Any field classified neither
// way is an error: failing closed beats leaking a field nobody reviewed.
func marshalRedacted(v any, secret, public map[string]bool) ([]byte, error) {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Struct {
		return nil, fmt.Errorf("account: marshalRedacted expects a struct, got %s", rv.Kind())
	}
	rt := rv.Type()
	out := make(map[string]any, rt.NumField())
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		if secret[f.Name] {
			continue
		}
		if !public[f.Name] {
			return nil, fmt.Errorf("account: field %q is classified neither secret nor public; refusing to serialize", f.Name)
		}
		name := strings.SplitN(f.Tag.Get("json"), ",", 2)[0]
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out[name] = rv.Field(i).Interface()
	}
	return json.Marshal(out)
}

// MarshalJSON redacts secrets: Account's JSON form is a display surface, not
// the storage format.
func (a Account) MarshalJSON() ([]byte, error) {
	return marshalRedacted(a, accountSecretFields, accountPublicFields)
}

// MarshalJSON runs the same structural guard: a secret field accidentally
// added to PublicAccount fails loudly instead of shipping.
func (p PublicAccount) MarshalJSON() ([]byte, error) {
	return marshalRedacted(p, noSecretFields, publicAccountFields)
}

func (a Account) String() string {
	return fmt.Sprintf("Account{ID:%s Host:%s Role:%s Email:%s Status:%s Provider:%s LeaseOwner:%s}",
		a.ID, a.Host, a.Role, a.Email, a.Status, a.Provider, a.LeaseOwner)
}

func (a Account) GoString() string {
	return fmt.Sprintf("account.Account{ID:%q Host:%q Role:%q Email:%q Status:%q Provider:%q ProviderAccountID:%q LeaseOwner:%q}",
		a.ID, a.Host, a.Role, a.Email, a.Status, a.Provider, a.ProviderAccountID, a.LeaseOwner)
}

// validProvider reports whether p is in the strict provider whitelist.
func validProvider(p string) bool {
	switch p {
	case "manual", "mailtm", "imap":
		return true
	}
	return false
}
