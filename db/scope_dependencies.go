package db

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
)

// DependencyHit is one host an in-scope target uses, with how it was learned.
type DependencyHit struct {
	Host       string
	Provenance string
	// Accession contract, when the host challenges for it (e.g. Azure APIM names the
	// required subscription-key header and the realm path in WWW-Authenticate).
	Gateway         string // "apim" when recognised
	AccessionHeader string // e.g. "Ocp-Apim-Subscription-Key"
	RealmPath       string // e.g. "/logs"
}

// hostFromValue extracts a hostname from a URL, a scheme-relative value, or a bare
// host token. Empty when the value is not a host-shaped string.
// attrValue reads a quoted or bare attribute (name, realm) out of a challenge header.
func attrValue(value, attr string) string {
	i := strings.Index(strings.ToLower(value), strings.ToLower(attr)+"=")
	if i < 0 {
		return ""
	}
	rest := strings.TrimSpace(value[i+len(attr)+1:])
	if strings.HasPrefix(rest, `"`) {
		rest = strings.TrimPrefix(rest, `"`)
		if j := strings.Index(rest, `"`); j >= 0 {
			return rest[:j]
		}
		return rest
	}
	if j := strings.IndexAny(rest, " ,"); j >= 0 {
		return rest[:j]
	}
	return rest
}

// realmPath returns the path component of a challenge realm (URL or host/path form).
func realmPath(realm string) string {
	if strings.Contains(realm, "://") {
		if u, err := url.Parse(realm); err == nil {
			return u.Path
		}
		return ""
	}
	if i := strings.Index(realm, "/"); i >= 0 {
		return realm[i:]
	}
	return ""
}

func hostFromValue(v string) string {
	v = strings.TrimSpace(strings.Trim(v, `"'<>(),;`))
	if v == "" || v == "*" || v == "'self'" || strings.EqualFold(v, "self") {
		return ""
	}
	if strings.Contains(v, "://") {
		if u, err := url.Parse(v); err == nil {
			return DomainKey(stripHostPort(u.Hostname()))
		}
		return ""
	}
	if strings.HasPrefix(v, "//") {
		if u, err := url.Parse("https:" + v); err == nil {
			return DomainKey(stripHostPort(u.Hostname()))
		}
		return ""
	}
	if strings.ContainsAny(v, " /:") {
		return ""
	}
	return DomainKey(stripHostPort(v))
}

// ExtractDependencyHosts reads response headers and returns the hosts an in-scope
// target uses. Only header-borne provenance is used (no body guessing): API gateway
// realms, CSP allow-lists, redirects, CORS origins and preconnect links. Source host
// itself and IP literals are not recorded as dependencies.
func ExtractDependencyHosts(headers map[string][]string, sourceHost string) []DependencyHit {
	src := DomainKey(sourceHost)
	seen := map[string]bool{}
	var out []DependencyHit
	add := func(raw, provenance string) {
		host := hostFromValue(raw)
		if host == "" || host == src || seen[host] || net.ParseIP(host) != nil {
			return
		}
		seen[host] = true
		out = append(out, DependencyHit{Host: host, Provenance: provenance})
	}
	for key, values := range headers {
		lk := strings.ToLower(key)
		for _, value := range values {
			switch lk {
			case "www-authenticate":
				// Real captured shapes:
				//   AzureApiManagementKey realm="https://apim…/logs",name="Ocp-Apim-Subscription-Key",type="header"
				//   AzureApiManagementKey realm=apim…/logs
				gateway := ""
				if strings.EqualFold(strings.TrimSpace(strings.SplitN(value, " ", 2)[0]), "AzureApiManagementKey") {
					gateway = "apim"
				}
				headerName := attrValue(value, "name")
				realm := attrValue(value, "realm")
				// An unquoted realm carries its path ("apim…/logs"); the host is the part
				// before it. A quoted realm is a URL and hostFromValue handles it.
				hostSource := realm
				if !strings.Contains(realm, "://") {
					if j := strings.Index(realm, "/"); j >= 0 {
						hostSource = realm[:j]
					}
				}
				before := len(out)
				add(hostSource, "www-authenticate realm")
				if len(out) > before && (gateway != "" || headerName != "") {
					hit := &out[len(out)-1]
					hit.Gateway = gateway
					hit.AccessionHeader = headerName
					hit.RealmPath = realmPath(realm)
				}
			case "content-security-policy", "content-security-policy-report-only":
				// One directive per ;-separated segment: the first token names the
				// directive (default-src, connect-src, ...) and is not a host, which is
				// what used to get recorded as a dependency.
				for _, directive := range strings.Split(value, ";") {
					fields := strings.Fields(directive)
					if len(fields) < 2 {
						continue
					}
					for _, tok := range fields[1:] {
						add(tok, "content-security-policy")
					}
				}
			case "location":
				add(value, "location redirect")
			case "access-control-allow-origin":
				add(value, "cors allow-origin")
			case "link":
				for _, part := range strings.Split(value, ",") {
					p := strings.TrimSpace(part)
					if strings.HasPrefix(p, "<") {
						if end := strings.Index(p, ">"); end > 0 {
							add(p[1:end], "link preconnect")
						}
					}
				}
			}
		}
	}
	return out
}

// IngestDependencyHosts records extracted hosts for one task. Idempotent per host.
func (d *DB) IngestDependencyHosts(taskID int64, sourceHost string, headers map[string][]string) (int, error) {
	if taskID <= 0 {
		return 0, fmt.Errorf("task id is required")
	}
	inserted := 0
	for _, hit := range ExtractDependencyHosts(headers, sourceHost) {
		res, err := d.Exec(`INSERT INTO task_dependency_host
(task_id, host, provenance, source_host, gateway, accession_header, realm_path)
VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (task_id, host) DO NOTHING`,
			taskID, hit.Host, hit.Provenance, sourceHost, hit.Gateway, hit.AccessionHeader, hit.RealmPath)
		if err != nil {
			return inserted, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			inserted++
		}
	}
	// The hop was recorded: refresh the materialized closure so hosts reachable only
	// through this new edge (a dependency of a dependency) become authorized too.
	if inserted > 0 {
		if _, err := d.RecomputeDependencyClosure(taskID); err != nil {
			return inserted, err
		}
	}
	return inserted, nil
}

// RecomputeDependencyClosure rebuilds one task's materialized dependency closure from
// its recorded one-hop edges. Entry hosts are the sources that are not themselves a
// dependency of anyone inside the task (in-degree zero): ingestion only runs for
// hosts whose observation passed the authorization gate, so those entries are the
// in-scope surface. BFS from them yields every host reachable by dependency at any
// depth, with the root, depth and host chain recorded for provenance. Cycle-only
// components (no entry) contribute nothing rather than inventing authorization.
func (d *DB) RecomputeDependencyClosure(taskID int64) (int, error) {
	if taskID <= 0 {
		return 0, fmt.Errorf("task id is required")
	}
	rows, err := d.Query(`SELECT source_host, host, provenance FROM task_dependency_host WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return 0, err
	}
	type edge struct {
		to, provenance string
	}
	adj := map[string][]edge{}
	incoming := map[string]bool{}
	for rows.Next() {
		var source, host, provenance string
		if err := rows.Scan(&source, &host, &provenance); err != nil {
			rows.Close()
			return 0, err
		}
		if source == "" || host == "" || source == host {
			continue
		}
		adj[source] = append(adj[source], edge{to: host, provenance: provenance})
		incoming[host] = true
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}

	type reached struct {
		depth      int
		root, path string
		provenance string
	}
	best := map[string]reached{}
	var queue []string
	// Entry hosts keep ingestion order for deterministic paths across ties.
	entries := make([]string, 0, len(adj))
	for source := range adj {
		if !incoming[source] {
			entries = append(entries, source)
		}
	}
	// Map iteration does not order entries; sort for deterministic closure paths.
	sort.Strings(entries)
	for _, root := range entries {
		queue = append(queue, root+"\x00"+root)
		best[root] = reached{depth: 0, root: root, path: root}
	}
	for len(queue) > 0 {
		state := queue[0]
		queue = queue[1:]
		i := strings.IndexByte(state, 0)
		from, path := state[:i], state[i+1:]
		current := best[from]
		for _, e := range adj[from] {
			nextPath := path + " > " + e.to
			depth := current.depth + 1
			prior, seen := best[e.to]
			if seen && prior.depth <= depth {
				continue
			}
			best[e.to] = reached{depth: depth, root: current.root, path: nextPath, provenance: e.provenance}
			queue = append(queue, e.to+"\x00"+nextPath)
		}
	}

	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`DELETE FROM task_dependency_closure WHERE task_id=$1`, taskID); err != nil {
		return 0, err
	}
	count := 0
	for host, hit := range best {
		if hit.depth == 0 {
			continue // entry hosts are authorized by scope, not by the closure
		}
		if _, err := tx.Exec(`INSERT INTO task_dependency_closure
(task_id, host, depth, root_host, path, provenance) VALUES ($1,$2,$3,$4,$5,$6)`,
			taskID, host, hit.depth, hit.root, hit.path, hit.provenance); err != nil {
			return 0, err
		}
		count++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return count, nil
}
