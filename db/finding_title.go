package db

import (
	"context"
	"database/sql"
	"strings"
	"unicode/utf8"
)

// A finding's name is a heading in every surface, so it is shortened at recording time; the
// migration backfills rows written before that rule.

const (
	// MaxFindingTitleRunes fits a class, endpoint and technique on one heading line.
	MaxFindingTitleRunes = 96
	// minFindingTitleRunes rejects a clause that is only a generic prefix ("SQLi", "IDOR on GET").
	minFindingTitleRunes = 24
)

// A colon or dash usually separates the headline from the impact detail appended to it.
var findingTitleBoundaries = []string{": ", " — ", " – ", " - ", " | ", " ("}

// DeriveFindingTitle reports whether it shortened the name; short names pass through unchanged.
func DeriveFindingTitle(raw string) (title string, shortened bool) {
	title, _, shortened = splitFindingHeadline(raw)
	return title, shortened
}

// splitFindingHeadline also returns what did not fit, which the summary receives so nothing is lost.
func splitFindingHeadline(raw string) (title, remainder string, shortened bool) {
	title = strings.Join(strings.Fields(raw), " ")
	if title == "" {
		return "", "", false
	}
	if utf8.RuneCountInString(title) <= MaxFindingTitleRunes {
		return title, "", false
	}
	for _, sep := range findingTitleBoundaries {
		i := strings.Index(title, sep)
		if i < 0 {
			continue
		}
		prefix := title[:i]
		if utf8.RuneCountInString(prefix) < minFindingTitleRunes || utf8.RuneCountInString(prefix) > MaxFindingTitleRunes {
			continue
		}
		return trimFindingTitle(prefix), trimFindingDetail(title[i+len(sep):]), true
	}
	cut := wordCutRunes(title)
	body := trimFindingTitle(string([]rune(title)[:cut]))
	return body + "…", trimFindingDetail(string([]rune(title)[cut:])), true
}

// PreserveFindingDetail stores the leftover detail before the agent's summary without duplicating text.
func PreserveFindingDetail(originalName, summary string) string {
	_, remainder, shortened := splitFindingHeadline(originalName)
	if !shortened || remainder == "" {
		return summary
	}
	if strings.Contains(strings.ToLower(summary), strings.ToLower(remainder)) {
		return summary
	}
	if strings.TrimSpace(summary) == "" {
		return remainder
	}
	return remainder + "\n\n" + summary
}

// stripTitlePrefix drops a leading duplicate of the title from a summary (case-insensitive).
func stripTitlePrefix(name, summary string) string {
	name = strings.Join(strings.Fields(name), " ")
	summary = strings.TrimSpace(summary)
	if name == "" || len(summary) <= len(name) {
		return summary
	}
	if !strings.EqualFold(summary[:len(name)], name) {
		return summary
	}
	rest := trimFindingDetail(summary[len(name):])
	if rest == "" {
		return summary
	}
	return rest
}

// trimFindingDetail cleans the seam where a heading was cut from its detail.
func trimFindingDetail(s string) string {
	return strings.TrimLeft(s, " \t\n:;,—–-|(")
}

// wordCutRunes cuts at a word boundary, reserving one rune for the ellipsis.
func wordCutRunes(s string) int {
	runes := []rune(s)
	limit := MaxFindingTitleRunes - 1
	cut := limit
	for cut > 0 && runes[cut] != ' ' {
		cut--
	}
	if cut < minFindingTitleRunes {
		cut = limit
	}
	return cut
}

// trimFindingTitle removes trailing separator/punctuation noise left by cutting at a clause.
func trimFindingTitle(s string) string {
	return strings.TrimRight(strings.TrimSpace(s), " .:;,—–-|(")
}

// BackfillFindingTitles shortens old rows and strips summaries that repeat their title; idempotent.
func BackfillFindingTitles(ctx context.Context, conn *sql.Conn) (int64, error) {
	const batch = 200
	var updated int64
	for {
		rows, err := conn.QueryContext(ctx, `
SELECT id, name, summary, node_id FROM findings
WHERE char_length(name) > $1 ORDER BY id LIMIT $2`, MaxFindingTitleRunes, batch)
		if err != nil {
			return updated, err
		}
		type finding struct {
			id      int64
			name    string
			summary string
			nodeID  sql.NullInt64
		}
		var todo []finding
		for rows.Next() {
			var f finding
			if err := rows.Scan(&f.id, &f.name, &f.summary, &f.nodeID); err != nil {
				rows.Close()
				return updated, err
			}
			todo = append(todo, f)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return updated, err
		}
		rows.Close()
		if len(todo) == 0 {
			break
		}
		for _, f := range todo {
			title, remainder, shortened := splitFindingHeadline(f.name)
			if !shortened {
				continue
			}
			summary := mergeFindingDetail(remainder, f.summary)
			if _, err := conn.ExecContext(ctx,
				`UPDATE findings SET name = $1, summary = $2 WHERE id = $3`, title, summary, f.id); err != nil {
				return updated, err
			}
			if f.nodeID.Valid && f.nodeID.Int64 > 0 {
				// The finding node carries the same prose for graph reads; keep the graph and the
				// table agreeing so the detail view and the ledger show one title.
				if _, err := conn.ExecContext(ctx, `
UPDATE exploration_nodes
SET payload = jsonb_set(jsonb_set(payload, '{name}', to_jsonb($1::text), true), '{summary}', to_jsonb($2::text), true)
WHERE id = $3`, title, summary, f.nodeID.Int64); err != nil {
					return updated, err
				}
			}
			updated++
		}
		if len(todo) < batch {
			break
		}
	}
	repaired, err := repairDuplicatedFindingSummaries(ctx, conn)
	if err != nil {
		return updated, err
	}
	return updated + repaired, nil
}

// repairDuplicatedFindingSummaries strips a summary's leading duplicate of its own title.
func repairDuplicatedFindingSummaries(ctx context.Context, conn *sql.Conn) (int64, error) {
	const batch = 200
	var repaired int64
	for {
		rows, err := conn.QueryContext(ctx, `
SELECT id, name, summary, node_id FROM findings
WHERE name <> '' AND char_length(summary) > char_length(name) + 4
  AND lower(left(summary, char_length(name))) = lower(name)
ORDER BY id LIMIT $1`, batch)
		if err != nil {
			return repaired, err
		}
		type row struct {
			id      int64
			name    string
			summary string
			nodeID  sql.NullInt64
		}
		var todo []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.name, &r.summary, &r.nodeID); err != nil {
				rows.Close()
				return repaired, err
			}
			todo = append(todo, r)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return repaired, err
		}
		rows.Close()
		if len(todo) == 0 {
			return repaired, nil
		}
		for _, r := range todo {
			summary := stripTitlePrefix(r.name, r.summary)
			if summary == r.summary {
				continue
			}
			if _, err := conn.ExecContext(ctx, `UPDATE findings SET summary = $1 WHERE id = $2`, summary, r.id); err != nil {
				return repaired, err
			}
			if r.nodeID.Valid && r.nodeID.Int64 > 0 {
				if _, err := conn.ExecContext(ctx, `
UPDATE exploration_nodes SET payload = jsonb_set(payload, '{summary}', to_jsonb($1::text), true) WHERE id = $2`, summary, r.nodeID.Int64); err != nil {
					return repaired, err
				}
			}
			repaired++
		}
		if len(todo) < batch {
			return repaired, nil
		}
	}
}

// mergeFindingDetail joins a preserved detail with the agent's own summary.
func mergeFindingDetail(detail, summary string) string {
	detail = strings.TrimSpace(detail)
	if detail == "" {
		return summary
	}
	if strings.Contains(strings.ToLower(summary), strings.ToLower(detail)) {
		return summary
	}
	if strings.TrimSpace(summary) == "" {
		return detail
	}
	return detail + "\n\n" + summary
}
