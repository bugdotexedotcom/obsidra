package traffic

import (
	"context"
	"net/url"
	"strings"
	"time"
)

// ExchangeSignal is a compact summary of a recorded HTTP exchange used to
// evaluate machine-checkable death conditions on evidence-gated target learnings.
type ExchangeSignal struct {
	ExchangeID  string
	Host        string
	Method      string
	Path        string
	StatusCode  int
	BodySnippet string
}

// HasExchange reports whether an exchange ID exists in the recording store.
func (t *Traffic) HasExchange(ctx context.Context, exchangeID string) bool {
	if t == nil || t.db == nil || strings.TrimSpace(exchangeID) == "" {
		return false
	}
	var one int
	err := t.db.QueryRowContext(ctx, `SELECT 1 FROM exchanges WHERE id = ? LIMIT 1`, strings.TrimSpace(exchangeID)).Scan(&one)
	return err == nil && one == 1
}

// RecentExchangeSignals returns compact response signals for exchanges captured
// since `since`, bounded by `limit`, for automatic memory death-condition evaluation.
func (t *Traffic) RecentExchangeSignals(ctx context.Context, since time.Time, limit int) ([]ExchangeSignal, error) {
	if t == nil || t.db == nil {
		return nil, nil
	}
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	rows, err := t.db.QueryContext(ctx, `
SELECT id, COALESCE(host,''), COALESCE(method,''), COALESCE(url,''), COALESCE(status,0)
FROM exchanges
WHERE ts >= ?
ORDER BY ts DESC, id DESC
LIMIT ?`, since.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ExchangeSignal
	for rows.Next() {
		var s ExchangeSignal
		var rawURL string
		if rows.Scan(&s.ExchangeID, &s.Host, &s.Method, &rawURL, &s.StatusCode) != nil {
			continue
		}
		if u, uerr := url.Parse(rawURL); uerr == nil {
			s.Path = u.Path
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
