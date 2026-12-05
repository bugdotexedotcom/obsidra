package server

import (
	"net"
	"net/url"
	"strings"

	"obsidra/db"
)

// reconAssetStore is the slice of the asset store used by passive recon
// actions. Keeping it small makes the write-through behavior directly testable
// without a live PostgreSQL instance.
type reconAssetStore interface {
	TaskAllowsHostAuthorized(taskID int64, host string) (bool, error)
	UpsertSubdomain(req db.UpsertSubdomainReq) (int64, error)
	UpsertHTTPService(req db.UpsertHTTPServiceReq) (int64, error)
}

type reconSubdomainObservation struct {
	Host        string
	RecordType  string
	RecordValue []string
}

type reconServiceObservation struct {
	URL           string
	StatusCode    *int
	ContentLength *int64
	PageTitle     string
	Technologies  []string
	IP            string
}

func reconSubdomainObservationsFromHosts(hosts []string) []reconSubdomainObservation {
	out := make([]reconSubdomainObservation, 0, len(hosts))
	for _, host := range hosts {
		out = append(out, reconSubdomainObservation{Host: host})
	}
	return out
}

// reconAssetStoreForTask returns the asset store only when it can safely persist
// task-linked discoveries. Recon tools can also be exercised directly without
// a Manager (unit tests, CLI probes), in which case there is nothing to write.
func (s *Server) reconAssetStoreForTask(taskID int64) reconAssetStore {
	if s == nil || s.m == nil || taskID <= 0 {
		return nil
	}
	store := s.m.Assets()
	if store == nil {
		return nil
	}
	return store
}

// autoPersistReconSubdomains writes unique, task-authorized subdomain
// discoveries straight into the asset graph. It is intentionally a no-op for
// unscoped/None task IDs: passive recon must never silently create global assets
// or widen the task's authorized scope.
func autoPersistReconSubdomains(store reconAssetStore, taskID int64, observations []reconSubdomainObservation) int {
	if store == nil || taskID <= 0 || len(observations) == 0 {
		return 0
	}
	seen := make(map[string]bool, len(observations))
	persisted := 0
	for _, obs := range observations {
		host := normalizeReconHostname(obs.Host)
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		allowed, err := store.TaskAllowsHostAuthorized(taskID, host)
		if err != nil || !allowed {
			continue
		}
		recordType, recordValue := normalizeReconDNSRecord(obs.RecordType, obs.RecordValue)
		if _, err := store.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  recordType,
			RecordValue: recordValue,
			TaskID:      taskID,
		}); err == nil {
			persisted++
		}
	}
	return persisted
}

// autoPersistReconHTTPServices persists only confirmed live HTTP responses
// (status > 0). Each UpsertHTTPService call also attaches its root_domain and
// subdomain rows through the existing asset-store side effects.
func autoPersistReconHTTPServices(store reconAssetStore, taskID int64, observations []reconServiceObservation) int {
	if store == nil || taskID <= 0 || len(observations) == 0 {
		return 0
	}
	seen := make(map[string]bool, len(observations))
	persisted := 0
	for _, obs := range observations {
		rawURL := strings.TrimSpace(obs.URL)
		if rawURL == "" || seen[rawURL] {
			continue
		}
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			continue
		}
		seen[rawURL] = true
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		allowed, err := store.TaskAllowsHostAuthorized(taskID, host)
		if err != nil || !allowed {
			continue
		}
		req := db.UpsertHTTPServiceReq{
			URL:           rawURL,
			StatusCode:    obs.StatusCode,
			ContentLength: obs.ContentLength,
			PageTitle:     obs.PageTitle,
			Technologies:  uniqueSortedStrings(obs.Technologies),
			TaskID:        taskID,
		}
		if ip := net.ParseIP(host); ip != nil {
			req.IP = ip.String()
		}
		if _, err := store.UpsertHTTPService(req); err == nil {
			persisted++
		}
	}
	return persisted
}

func normalizeReconHostname(raw string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if h == "" || strings.ContainsAny(h, " /:*?@[]\\\t\r\n") {
		return ""
	}
	if net.ParseIP(h) != nil {
		return ""
	}
	return h
}

func normalizeReconDNSRecord(recordType string, values []string) (string, []string) {
	rt := strings.ToUpper(strings.TrimSpace(recordType))
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	if len(out) == 0 {
		return "", nil
	}
	if rt != "A" && rt != "AAAA" && rt != "CNAME" {
		rt = ""
	}
	if rt == "" {
		ip := net.ParseIP(out[0])
		switch {
		case ip == nil:
			rt = "CNAME"
		case ip.To4() != nil:
			rt = "A"
		default:
			rt = "AAAA"
		}
	}
	return rt, out
}

func uniqueSortedStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}
