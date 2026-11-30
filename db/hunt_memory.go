package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Hunt memory: what previous tasks learned about a host, so a new task does not spend its
// budget re-walking directions that were already exhausted. The exploration graph is
// per-task; this table is the cross-task layer on top of it.
//
// A row is keyed by (host, vuln class, technique). Counters accumulate: a direction that
// failed on three tasks in a row should be visibly dead, and one that worked should be
// visible as a known way in. Nothing here is authoritative - it is priors for planning, so
// entries stay short and every row carries the task that last touched it.

// HuntOutcome is the outcome recorded for one attempt.
type HuntOutcome string

const (
	HuntWorked       HuntOutcome = "worked"
	HuntFailed       HuntOutcome = "failed"
	HuntInconclusive HuntOutcome = "inconclusive"
)

// HuntMemoryEntry is one attempt to record.
type HuntMemoryEntry struct {
	ScopeHost string
	VulnClass string
	Technique string
	Outcome   HuntOutcome
	Note      string
	TaskID    int64
}

// HuntMemory is one stored row.
type HuntMemory struct {
	ID          int64       `json:"id"`
	ScopeHost   string      `json:"scope_host"`
	VulnClass   string      `json:"vuln_class,omitempty"`
	Technique   string      `json:"technique,omitempty"`
	Attempts    int         `json:"attempts"`
	Successes   int         `json:"successes"`
	Failures    int         `json:"failures"`
	LastOutcome HuntOutcome `json:"last_outcome,omitempty"`
	LastNote    string      `json:"last_note,omitempty"`
	LastTaskID  int64       `json:"last_task_id,omitempty"`
	// TechniqueCluster is the derived bucket this technique belongs to (see
	// TechniqueCluster). It exists so recall can aggregate variants of the same approach
	// instead of treating every phrasing as a separate lesson.
	TechniqueCluster string `json:"technique_cluster,omitempty"`
	UpdatedAt        string `json:"updated_at"`
}

// maxMemoryField bounds what one entry can write: memory is a hint, not a report body, and
// an unbounded note would become a second finding store.
const (
	maxMemoryTechnique = 160
	maxMemoryNote      = 400
)

// RecordHuntMemory upserts one attempt. A direction that worked and one that failed are the
// same row with different counters, so recall can rank "known dead" and "known way in" from
// the same table instead of two competing ones.
func (d *DB) RecordHuntMemory(ctx context.Context, e HuntMemoryEntry) error {
	host := normalizeHuntHost(e.ScopeHost)
	if host == "" {
		return errors.New("hunt memory needs a host")
	}
	outcome := e.Outcome
	switch outcome {
	case HuntWorked, HuntFailed, HuntInconclusive:
	default:
		return fmt.Errorf("unknown hunt outcome %q", outcome)
	}
	class := strings.ToLower(strings.TrimSpace(e.VulnClass))
	technique := trimMemory(e.Technique, maxMemoryTechnique)
	_, err := d.ExecContext(ctx, `
INSERT INTO hunt_memory (scope_host, vuln_class, technique, technique_cluster, attempts, successes, failures, last_outcome, last_note, last_task_id, updated_at)
VALUES ($1,$2,$3,$7,1,
        CASE WHEN $4='worked' THEN 1 ELSE 0 END,
        CASE WHEN $4='failed' THEN 1 ELSE 0 END,
        $4, $5, NULLIF($6,0), now())
ON CONFLICT (scope_host, vuln_class, technique) DO UPDATE SET
    attempts          = hunt_memory.attempts + 1,
    successes         = hunt_memory.successes + CASE WHEN $4='worked' THEN 1 ELSE 0 END,
    failures          = hunt_memory.failures  + CASE WHEN $4='failed' THEN 1 ELSE 0 END,
    last_outcome      = $4,
    last_note         = $5,
    last_task_id      = NULLIF($6,0),
    technique_cluster = $7,
    updated_at        = now()`,
		host, class, technique,
		string(outcome), trimMemory(e.Note, maxMemoryNote), e.TaskID, TechniqueCluster(class, technique))
	return err
}

// HuntMemoryQuery selects rows for recall. Empty fields mean "no constraint"; Class set to
// "" only matches rows that named no class.
type HuntMemoryQuery struct {
	// Host matches the row host, its subdomains (when the row is a root domain) and, when
	// HasHost is false, the caller explicitly wants every host.
	Host string
	// RootDomain, when set, also matches rows stored under that root domain.
	RootDomain string
	Class      *string // nil = any class
	OnlyDead   bool    // failures > successes: directions worth not repeating
	OnlyWorked bool    // successes > 0
	Limit      int
}

// SearchHuntMemory returns the most relevant memories: works first when asked for wins,
// dead ends first when asked to avoid them, otherwise recency.
func (d *DB) SearchHuntMemory(ctx context.Context, q HuntMemoryQuery) ([]HuntMemory, error) {
	limit := q.Limit
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	host := normalizeHuntHost(q.Host)
	root := normalizeHuntHost(q.RootDomain)
	args := []any{host, root, limit}
	var classCond string
	if q.Class != nil {
		args = append(args, strings.ToLower(strings.TrimSpace(*q.Class)))
		classCond = fmt.Sprintf(" AND m.vuln_class = $%d", len(args))
	}
	var outcomeCond string
	switch {
	case q.OnlyDead:
		outcomeCond = " AND m.failures > m.successes AND m.failures > 0"
	case q.OnlyWorked:
		outcomeCond = " AND m.successes > 0"
	}
	order := "m.updated_at DESC"
	switch {
	case q.OnlyWorked:
		order = "m.successes DESC, m.updated_at DESC"
	case q.OnlyDead:
		order = "m.failures DESC, m.updated_at DESC"
	}
	rows, err := d.QueryContext(ctx, `
SELECT m.id, m.scope_host, m.vuln_class, m.technique, m.attempts, m.successes, m.failures,
       m.last_outcome, m.last_note, COALESCE(m.last_task_id,0), m.technique_cluster,
       to_char(m.updated_at,'YYYY-MM-DD"T"HH24:MI:SSOF')
FROM hunt_memory m
WHERE ($1 = '' OR m.scope_host = $1 OR m.scope_host LIKE '%.' || $1)
  AND ($2 = '' OR m.scope_host = $2 OR m.scope_host LIKE '%.' || $2)
`+classCond+outcomeCond+`
ORDER BY `+order+` LIMIT $3`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HuntMemory{}
	for rows.Next() {
		var m HuntMemory
		if err := rows.Scan(&m.ID, &m.ScopeHost, &m.VulnClass, &m.Technique, &m.Attempts,
			&m.Successes, &m.Failures, &m.LastOutcome, &m.LastNote, &m.LastTaskID,
			&m.TechniqueCluster, &m.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// HuntHostsForAssets resolves asset ids to hostnames for memory scope. Only the hosts are
// selected: memory keys are hosts, not assets, so an asset deleted later still leaves the
// lesson attached to the target.
func (d *DB) HuntHostsForAssets(ctx context.Context, assetIDs []int64) ([]string, error) {
	if len(assetIDs) == 0 {
		return nil, nil
	}
	rows, err := d.QueryContext(ctx, `
SELECT COALESCE(NULLIF(domain,''), NULLIF(root_domain,''), NULLIF(url,'')) FROM assets WHERE id = ANY($1)`, assetIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	var hosts []string
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		host := hostOf(raw)
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		hosts = append(hosts, host)
	}
	return hosts, rows.Err()
}

// normalizeHuntHost lowercases and strips a scheme/port/path so the same target always maps
// to one row.
func normalizeHuntHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	raw = strings.TrimSuffix(strings.ToLower(raw), ".")
	if i := strings.IndexAny(raw, "/?#"); i >= 0 {
		raw = raw[:i]
	}
	if i := strings.LastIndex(raw, ":"); i > 0 && !strings.Contains(raw[i:], "]") {
		raw = raw[:i]
	}
	return raw
}

func hostOf(raw string) string { return normalizeHuntHost(raw) }

// trimMemory keeps stored notes bounded and single-line.
func trimMemory(s string, max int) string {
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if len(s) <= max {
		return s
	}
	return s[:max]
}

// Technique clustering.
//
// A row is keyed by the technique STRING, so the same approach phrased two ways becomes two
// rows: "time-based blind SQLi on the product id" and "blind sqli via pg_sleep in search"
// both count 1 attempt instead of 2, and a direction that failed three times across three
// phrasings does not look dead. The cluster collapses a technique into the approach it
// represents (family/channel) so recall can aggregate the variants while keeping the raw
// string for display.

// techniqueFamilies maps the class/technique text to the payload family. Ordered: the first
// match wins, so a compound phrase ("ssrf to gopher") lands on the transport it names.
var techniqueFamilies = []struct {
	family   string
	keywords []string
}{
	{"sqli", []string{"sql injection", "sqli", "union select", "sqlmap"}},
	{"nosql", []string{"nosql", "mongo injection", "mongo query"}},
	{"xss", []string{"xss", "cross-site scripting", "cross site scripting"}},
	{"ssrf", []string{"ssrf", "server-side request forgery", "server side request forgery"}},
	{"xxe", []string{"xxe", "xml external entity", "external entity"}},
	{"cmdi", []string{"command injection", "os command", "shell injection", "remote code execution", "code execution", "rce", "log4j", "jndi"}},
	{"ssti", []string{"ssti", "template injection"}},
	{"ldap-injection", []string{"ldap injection"}},
	{"xpath-injection", []string{"xpath injection"}},
	{"traversal", []string{"path traversal", "directory traversal", "lfi", "file inclusion"}},
	{"idor", []string{"idor", "bola", "broken object", "insecure direct object"}},
	{"auth-bypass", []string{"auth bypass", "authentication bypass", "account takeover", "ato ", "jwt confusion"}},
	{"subdomain-takeover", []string{"subdomain takeover", "dangling cname"}},
	{"open-redirect", []string{"open redirect"}},
	{"race", []string{"race condition", "toctou"}},
	{"deserialization", []string{"deserialization", "deserialize", "pickle", "yaml.load"}},
	{"upload", []string{"file upload", "unrestricted upload", "webshell"}},
	{"csrf", []string{"csrf", "cross-site request forgery"}},
}

// techniqueChannels names the verification/transport channel, which is what most often
// distinguishes two techniques inside one family. Ordered by specificity: "time-based"
// before "blind", so "time-based blind sqli" is time-based rather than merely blind.
var techniqueChannels = []struct {
	channel  string
	keywords []string
}{
	{"time-based", []string{"time-based", "time based", "timing", "sleep(", "pg_sleep", "time delay", "time channel"}},
	{"boolean", []string{"boolean-based", "boolean based", "boolean oracle", "true/false", "true-false"}},
	{"error-based", []string{"error-based", "error based", "error message"}},
	{"oob", []string{"oob", "out-of-band", "out of band", "callback", "collaborator", "interactsh", "jndi", "ldap://", "rmi://"}},
	{"dns", []string{"dns exfil", "dns lookup", "dns query", "dns request", "unc path"}},
	{"reflected", []string{"reflected", "non-persistent", "non persistent"}},
	{"stored", []string{"stored", "persistent xss", "stored xss"}},
	{"blind", []string{"blind"}},
	{"union", []string{"union", "in-band", "in band"}},
	{"enumerable", []string{"enumerable", "sequential id", "predictable id", "id enumeration"}},
}

// TechniqueCluster collapses one (vuln_class, technique) pair into the approach it
// represents, e.g. "sqli/time-based" or "ssrf/oob". Unknown classes cluster on their own
// slugified class name, so a novel class still aggregates across phrasings of itself;
// only a completely nameless entry becomes "other".
func TechniqueCluster(vulnClass, technique string) string {
	text := strings.ToLower(strings.TrimSpace(vulnClass + " " + technique))
	family := techniqueFamily(text)
	if family == "" {
		family = slugMemoryWord(vulnClass)
	}
	if family == "" {
		family = "other"
	}
	if channel := techniqueChannel(text); channel != "" {
		return family + "/" + channel
	}
	return family
}

func techniqueFamily(text string) string {
	for _, f := range techniqueFamilies {
		for _, kw := range f.keywords {
			if strings.Contains(text, kw) {
				return f.family
			}
		}
	}
	return ""
}

func techniqueChannel(text string) string {
	for _, c := range techniqueChannels {
		for _, kw := range c.keywords {
			if strings.Contains(text, kw) {
				return c.channel
			}
		}
	}
	return ""
}

// slugMemoryWord is the fallback bucket for a class this build does not know: lowercase
// alphanumerics joined by single dashes, capped so one long class name cannot dominate.
func slugMemoryWord(s string) string {
	var b strings.Builder
	lastDash := true // suppresses a leading dash
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		case !lastDash:
			b.WriteByte('-')
			lastDash = true
		}
		if b.Len() >= 24 {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}

// HuntMemoryCluster is one aggregated direction: the sum of every stored technique that
// belongs to the same cluster, so three phrasings of one dead end read as one dead end.
type HuntMemoryCluster struct {
	Cluster     string      `json:"cluster"`
	Attempts    int         `json:"attempts"`
	Successes   int         `json:"successes"`
	Failures    int         `json:"failures"`
	Variants    int         `json:"variants"` // how many stored rows were summed
	LastOutcome HuntOutcome `json:"last_outcome,omitempty"`
	LastNote    string      `json:"last_note,omitempty"`
	UpdatedAt   string      `json:"updated_at"`
}

// SearchHuntMemoryClusters returns the same memory aggregated by technique cluster. The
// filters and ordering match SearchHuntMemory, but the dead/alive judgement is made on the
// SUMS: a direction that looks inconclusive row by row is visibly dead once its variants
// are added up.
func (d *DB) SearchHuntMemoryClusters(ctx context.Context, q HuntMemoryQuery) ([]HuntMemoryCluster, error) {
	limit := q.Limit
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	host := normalizeHuntHost(q.Host)
	root := normalizeHuntHost(q.RootDomain)
	args := []any{host, root, limit}
	var classCond string
	if q.Class != nil {
		args = append(args, strings.ToLower(strings.TrimSpace(*q.Class)))
		classCond = fmt.Sprintf(" AND m.vuln_class = $%d", len(args))
	}
	var having string
	order := "max(m.updated_at) DESC"
	switch {
	case q.OnlyDead:
		having = " HAVING SUM(m.failures) > SUM(m.successes) AND SUM(m.failures) > 0"
		order = "SUM(m.failures) DESC, max(m.updated_at) DESC"
	case q.OnlyWorked:
		having = " HAVING SUM(m.successes) > 0"
		order = "SUM(m.successes) DESC, max(m.updated_at) DESC"
	}
	rows, err := d.QueryContext(ctx, `
SELECT m.technique_cluster,
       SUM(m.attempts)::int, SUM(m.successes)::int, SUM(m.failures)::int, COUNT(*)::int,
       (array_agg(m.last_outcome ORDER BY m.updated_at DESC))[1],
       (array_agg(m.last_note ORDER BY m.updated_at DESC))[1],
       to_char(max(m.updated_at),'YYYY-MM-DD"T"HH24:MI:SSOF')
FROM hunt_memory m
WHERE ($1 = '' OR m.scope_host = $1 OR m.scope_host LIKE '%.' || $1)
  AND ($2 = '' OR m.scope_host = $2 OR m.scope_host LIKE '%.' || $2)
`+classCond+`
GROUP BY m.technique_cluster`+having+`
ORDER BY `+order+` LIMIT $3`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HuntMemoryCluster{}
	for rows.Next() {
		var c HuntMemoryCluster
		if err := rows.Scan(&c.Cluster, &c.Attempts, &c.Successes, &c.Failures, &c.Variants,
			&c.LastOutcome, &c.LastNote, &c.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// PruneHuntMemory deletes rows not touched for olderThan. Memory is a PRIOR, not a record:
// an attempt from a year ago says little about the target today, and keeping it forever
// means a host that was exhausted once stays "dead" after the application was rebuilt.
func (d *DB) PruneHuntMemory(ctx context.Context, olderThan time.Duration) (int64, error) {
	if olderThan <= 0 {
		return 0, errors.New("hunt memory retention must be positive")
	}
	res, err := d.ExecContext(ctx, `DELETE FROM hunt_memory WHERE updated_at < now() - make_interval(secs => $1)`,
		olderThan.Seconds())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneHuntMemoryToLimit keeps the most recently updated maxRows rows and deletes the rest,
// so an install that hunts thousands of hosts cannot grow the table without bound. The TTL
// prune handles age; this one handles volume.
func (d *DB) PruneHuntMemoryToLimit(ctx context.Context, maxRows int) (int64, error) {
	if maxRows < 0 {
		return 0, errors.New("hunt memory row limit must not be negative")
	}
	res, err := d.ExecContext(ctx, `
DELETE FROM hunt_memory WHERE id IN (
    SELECT id FROM hunt_memory ORDER BY updated_at DESC OFFSET $1
)`, maxRows)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// HuntMemoryStats reports the table's size and age range, for diagnostics and for the GC
// log line to be meaningful ("pruned 0" means nothing when the table was empty).
func (d *DB) HuntMemoryStats(ctx context.Context) (rows int, oldest, newest time.Time, err error) {
	err = d.QueryRowContext(ctx, `
SELECT COUNT(*)::int,
       COALESCE(to_timestamp(min(extract(epoch FROM updated_at))), to_timestamp(0)),
       COALESCE(to_timestamp(max(extract(epoch FROM updated_at))), to_timestamp(0))
FROM hunt_memory`).Scan(&rows, &oldest, &newest)
	return rows, oldest, newest, err
}

// CountHuntMemoryClusters reports how many distinct directions the table holds, which is
// what an operator actually cares about when the row count looks large.
func (d *DB) CountHuntMemoryClusters(ctx context.Context) (int, error) {
	var n int
	err := d.QueryRowContext(ctx, `SELECT COUNT(DISTINCT technique_cluster)::int FROM hunt_memory`).Scan(&n)
	return n, err
}

// BackfillHuntMemoryClusters fills technique_cluster for rows written before the column
// existed (the migration calls it, and it is also the repair path if a cluster derivation is
// ever corrected). Bounded batches so a large table cannot hold the migration lock for an
// unbounded time, and each row is updated only while its cluster is still empty, so a crash
// mid-backfill resumes on the next start instead of redoing the whole table.
func BackfillHuntMemoryClusters(ctx context.Context, conn *sql.Conn) (int64, error) {
	const batch = 500
	var updated int64
	for {
		rows, err := conn.QueryContext(ctx,
			`SELECT id, vuln_class, technique FROM hunt_memory WHERE technique_cluster = '' LIMIT $1`, batch)
		if err != nil {
			return updated, err
		}
		type pending struct {
			id    int64
			class string
			tech  string
		}
		var todo []pending
		for rows.Next() {
			var p pending
			if err := rows.Scan(&p.id, &p.class, &p.tech); err != nil {
				rows.Close()
				return updated, err
			}
			todo = append(todo, p)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return updated, err
		}
		rows.Close() // the connection must be free before the updates run
		if len(todo) == 0 {
			return updated, nil
		}
		for _, p := range todo {
			res, err := conn.ExecContext(ctx,
				`UPDATE hunt_memory SET technique_cluster = $1 WHERE id = $2 AND technique_cluster = ''`,
				TechniqueCluster(p.class, p.tech), p.id)
			if err != nil {
				return updated, err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				updated++
			}
		}
		if len(todo) < batch {
			return updated, nil
		}
	}
}
