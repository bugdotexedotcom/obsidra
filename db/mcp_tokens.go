package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// MCPToken is one inbound MCP access token. Only the token's SHA-256 hash is
// stored; the plaintext is shown once at creation and never again.
type MCPToken struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Scopes     []string   `json:"scopes"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

func splitScopes(raw string) []string {
	var out []string
	for _, s := range strings.Split(raw, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func joinScopes(scopes []string) string {
	cleaned := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if s = strings.TrimSpace(s); s != "" {
			cleaned = append(cleaned, s)
		}
	}
	return strings.Join(cleaned, ",")
}

func scanMCPToken(sc interface{ Scan(...any) error }) (*MCPToken, error) {
	var t MCPToken
	var scopes string
	var lastUsed, revoked sql.NullTime
	if err := sc.Scan(&t.ID, &t.Name, &scopes, &t.CreatedAt, &lastUsed, &revoked); err != nil {
		return nil, err
	}
	t.Scopes = splitScopes(scopes)
	if lastUsed.Valid {
		v := lastUsed.Time
		t.LastUsedAt = &v
	}
	if revoked.Valid {
		v := revoked.Time
		t.RevokedAt = &v
	}
	return &t, nil
}

const mcpTokenCols = `id, name, scopes, created_at, last_used_at, revoked_at`

// CreateMCPToken stores a new token. tokenHash must be the hash of the
// plaintext token; the plaintext never passes through here.
func (d *DB) CreateMCPToken(name, tokenHash string, scopes []string) (*MCPToken, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("token name is required")
	}
	if tokenHash == "" {
		return nil, errors.New("token hash is required")
	}
	return scanMCPToken(d.QueryRow(`INSERT INTO mcp_tokens(name, token_hash, scopes)
		VALUES ($1, $2, $3) RETURNING `+mcpTokenCols, name, tokenHash, joinScopes(scopes)))
}

// ListMCPTokens returns every token, revoked ones included, newest first. The
// hash is not part of the returned shape.
func (d *DB) ListMCPTokens() ([]*MCPToken, error) {
	rows, err := d.Query(`SELECT ` + mcpTokenCols + ` FROM mcp_tokens ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*MCPToken
	for rows.Next() {
		t, err := scanMCPToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeMCPToken marks a token revoked. Reports false when it was already
// revoked (or does not exist), so a repeat call is not an error.
func (d *DB) RevokeMCPToken(id int64) (bool, error) {
	r, err := d.Exec(`UPDATE mcp_tokens SET revoked_at=NOW() WHERE id=$1 AND revoked_at IS NULL`, id)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

// LookupMCPToken resolves a presented token hash. It returns nil (no error) for
// an unknown or revoked token.
func (d *DB) LookupMCPToken(tokenHash string) (*MCPToken, error) {
	row := d.QueryRow(`SELECT `+mcpTokenCols+` FROM mcp_tokens
		WHERE token_hash=$1 AND revoked_at IS NULL`, tokenHash)
	t, err := scanMCPToken(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return t, err
}

// TouchMCPToken records that a token authenticated a request. Best effort: the
// caller should not fail a request because the bookkeeping write failed.
func (d *DB) TouchMCPToken(id int64) error {
	_, err := d.Exec(`UPDATE mcp_tokens SET last_used_at=NOW() WHERE id=$1`, id)
	return err
}
