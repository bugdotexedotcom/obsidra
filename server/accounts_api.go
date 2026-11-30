package server

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"obsidra/account"
)

// Test-account vault over HTTP. The vault file is the storage; these handlers never move
// it and never write secrets anywhere but back into it. List responses use
// PublicAccount, whose MarshalJSON cannot carry a password or token by construction; the
// only shape that returns secrets is the explicit reveal.

// revealedAccount is the reveal DTO. account.Account's own MarshalJSON redacts secrets by
// design, so the explicit disclosure path needs its own shape.
type revealedAccount struct {
	ID                string    `json:"id"`
	Host              string    `json:"host"`
	Role              string    `json:"role"`
	Email             string    `json:"email"`
	Password          string    `json:"password,omitempty"`
	ProviderToken     string    `json:"provider_token,omitempty"`
	Status            string    `json:"status"`
	Provider          string    `json:"provider"`
	ProviderAccountID string    `json:"provider_account_id,omitempty"`
	VerificationError string    `json:"verification_error"`
	TaskID            int64     `json:"task_id"`
	CreatedBy         string    `json:"created_by"`
	LeaseOwner        string    `json:"lease_owner"`
	LeaseExpiresAt    time.Time `json:"lease_expires_at"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

func newRevealedAccount(record account.Account) revealedAccount {
	return revealedAccount{
		ID: record.ID, Host: record.Host, Role: record.Role, Email: record.Email,
		Password: record.Password, ProviderToken: record.ProviderToken,
		Status: record.Status, Provider: record.Provider, ProviderAccountID: record.ProviderAccountID,
		VerificationError: record.VerificationError, TaskID: record.TaskID, CreatedBy: record.CreatedBy,
		LeaseOwner: record.LeaseOwner, LeaseExpiresAt: record.LeaseExpiresAt,
		CreatedAt: record.CreatedAt, UpdatedAt: record.UpdatedAt,
	}
}

// serverAccountVault opens the vault for an HTTP handler. The path is resolved per call so a
// test (or a moved HOME) is honored without a server restart.
func serverAccountVault() (*account.Vault, error) {
	accountsPath, _, err := account.DefaultPaths()
	if err != nil {
		return nil, err
	}
	return account.NewVault(accountsPath), nil
}

// vaultHost normalizes the registry's host field: a bare host, host:port or absolute URL,
// stored as the host name (the tool does the same).
func vaultHost(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if strings.Contains(raw, "://") {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Hostname() == "" {
			return "", false
		}
		return strings.ToLower(parsed.Hostname()), true
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.Trim(strings.ToLower(raw), "[]")
	if raw == "" || strings.ContainsAny(raw, " /\\") {
		return "", false
	}
	return raw, true
}

// logReveal records an explicit credential disclosure without the value.
func logReveal(id, remote string) {
	log.Printf("[accounts] reveal %s requested from %s", id, remote)
}

func newVaultAccountID() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "acct-" + hex.EncodeToString(buf), nil
}

// vaultListAccounts serves the registry. Filters: task id, host substring, exact status and
// a free-text q over host/email/role/creator.
func (s *Server) vaultListAccounts(w http.ResponseWriter, r *http.Request) {
	vault, err := serverAccountVault()
	if err != nil {
		writeErr(w, 500, "the test-account vault path is unavailable")
		return
	}
	records, err := vault.List()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	query := r.URL.Query()
	host := strings.ToLower(strings.TrimSpace(query.Get("host")))
	status := strings.TrimSpace(query.Get("status"))
	q := strings.ToLower(strings.TrimSpace(query.Get("q")))
	taskID := int64(0)
	if raw := strings.TrimSpace(query.Get("task")); raw != "" {
		parsed, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil {
			writeErr(w, 400, "task must be a numeric task id")
			return
		}
		taskID = parsed
	}
	out := make([]account.PublicAccount, 0, len(records))
	for _, record := range records {
		if taskID > 0 && record.TaskID != taskID {
			continue
		}
		if host != "" && !strings.Contains(strings.ToLower(record.Host), host) {
			continue
		}
		if status != "" && !strings.EqualFold(record.Status, status) {
			continue
		}
		if q != "" {
			haystack := strings.ToLower(record.Host + "\x00" + record.Email + "\x00" + record.Role + "\x00" + record.CreatedBy)
			if !strings.Contains(haystack, q) {
				continue
			}
		}
		out = append(out, record)
	}
	writeJSON(w, 200, map[string]any{"accounts": out, "total": len(out)})
}

// vaultAddAccount registers an account the operator made by hand.
func (s *Server) vaultAddAccount(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Host          string `json:"host"`
		Role          string `json:"role"`
		Email         string `json:"email"`
		Password      string `json:"password"`
		ProviderToken string `json:"provider_token"`
		TaskID        int64  `json:"task_id"`
		Status        string `json:"status"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	host, ok := vaultHost(body.Host)
	if !ok {
		writeErr(w, 400, "host must be a bare host name or an absolute HTTP(S) URL")
		return
	}
	email := strings.TrimSpace(body.Email)
	password := body.Password
	token := strings.TrimSpace(body.ProviderToken)
	if email == "" && password == "" && token == "" {
		writeErr(w, 400, "add an email, a password or a provider token")
		return
	}
	if body.TaskID > 0 {
		if _, found := s.m.Task(strconv.FormatInt(body.TaskID, 10)); !found {
			writeErr(w, 400, "task does not exist")
			return
		}
	}
	status := strings.TrimSpace(body.Status)
	if status == "" {
		status = "active"
	}
	id, err := newVaultAccountID()
	if err != nil {
		writeErr(w, 500, "could not generate an account id")
		return
	}
	record := account.Account{
		ID: id, Host: host, Role: strings.TrimSpace(body.Role), Email: email,
		Password: password, ProviderToken: token, Status: status, Provider: "manual",
		TaskID: body.TaskID, CreatedBy: "operator",
	}
	vault, err := serverAccountVault()
	if err != nil {
		writeErr(w, 500, "the test-account vault path is unavailable")
		return
	}
	if err := vault.Save(record); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"account": record.Public()})
}

// vaultRevealAccount is the only read shape that returns credentials. It is read-only, so a
// live lease does not block it; the call is logged without the value.
func (s *Server) vaultRevealAccount(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	vault, err := serverAccountVault()
	if err != nil {
		writeErr(w, 500, "the test-account vault path is unavailable")
		return
	}
	record, err := vault.Reveal(id)
	if err != nil {
		writeErr(w, 404, "account not found")
		return
	}
	logReveal(id, r.RemoteAddr)
	writeJSON(w, 200, map[string]any{"account": newRevealedAccount(record)})
}

// vaultDeleteAccount refuses while a live lease exists: one click must not pull the account
// out from under a running worker. The body names the lease so the operator can explain it.
func (s *Server) vaultDeleteAccount(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	vault, err := serverAccountVault()
	if err != nil {
		writeErr(w, 500, "the test-account vault path is unavailable")
		return
	}
	records, err := vault.List()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, record := range records {
		if record.ID != id {
			continue
		}
		if record.LeaseOwner != "" && time.Now().Before(record.LeaseExpiresAt) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":            "this account is leased by a running task; stop the task or wait for the lease to end",
				"lease_owner":      record.LeaseOwner,
				"lease_expires_at": record.LeaseExpiresAt,
			})
			return
		}
		break
	}
	if err := vault.Delete(id); err != nil {
		writeErr(w, 404, "account not found")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true})
}
