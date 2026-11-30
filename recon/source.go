package recon

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"obsidra/db"
)

const (
	defaultPageSize = 100
	maxPageSize     = 1000
	maxCDXPages     = 1000
	maxCDXBodyBytes = 16 << 20
)

// Request describes one bounded source invocation.
type Request struct {
	TaskID   *int64
	Target   string
	PageSize int
	Resume   bool
}

// Source executes pages synchronously and emits committed public observations.
type Source interface {
	Name() string
	Run(ctx context.Context, store *db.ReconStore, req Request, emit func(db.Observation) error) error
}

type sourceTarget struct {
	host   string
	scheme string
}

func normalizeTarget(raw string) (sourceTarget, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return sourceTarget{}, errors.New("recon target is required")
	}
	candidate := raw
	if !strings.Contains(candidate, "://") {
		candidate = "https://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil || u.Host == "" || u.User != nil {
		return sourceTarget{}, errors.New("recon target must be an HTTP(S) host or URL without credentials")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return sourceTarget{}, errors.New("recon target scheme must be HTTP or HTTPS")
	}
	host, err := normalizedAuthority(u, scheme)
	if err != nil || host == "" {
		return sourceTarget{}, errors.New("recon target must contain a valid host")
	}
	return sourceTarget{host: host, scheme: scheme}, nil
}

func normalizedAuthority(u *url.URL, scheme string) (string, error) {
	hostname := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if hostname == "" || strings.ContainsAny(hostname, " \t\r\n") {
		return "", errors.New("invalid host")
	}
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		return net.JoinHostPort(hostname, port), nil
	}
	if strings.Contains(hostname, ":") {
		return "[" + hostname + "]", nil
	}
	return hostname, nil
}

func normalizeCDXURL(raw string, target sourceTarget) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("CDX record has no URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("CDX record URL is malformed")
	}
	if !u.IsAbs() {
		base := &url.URL{Scheme: target.scheme, Host: target.host, Path: "/"}
		u = base.ResolveReference(u)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return "", nil
	}
	host, err := normalizedAuthority(u, u.Scheme)
	if err != nil {
		return "", nil
	}
	if !strings.EqualFold(host, target.host) {
		return "", nil
	}
	u.Host = host
	u.Path = path.Clean("/" + strings.TrimPrefix(u.Path, "/"))
	u.RawPath = ""
	u.Fragment = ""
	u.RawFragment = ""
	return u.String(), nil
}

func cdxTime(raw string) time.Time {
	for _, layout := range []string{"20060102150405", time.RFC3339} {
		if parsed, err := time.Parse(layout, raw); err == nil {
			return parsed.UTC()
		}
	}
	return time.Time{}
}

func publicObservation(source string, taskID *int64, record cdxRecord, target sourceTarget) (db.Observation, error) {
	canonical, err := normalizeCDXURL(record.original, target)
	if err != nil || canonical == "" {
		return db.Observation{}, err
	}
	attributes := map[string]any{"url": canonical}
	evidence := map[string]any{"source": source, "original_url": record.original}
	for key, value := range map[string]string{
		"timestamp": record.timestamp,
		"mime":      record.mime,
		"status":    record.status,
		"digest":    record.digest,
		"length":    record.length,
	} {
		if value != "" {
			attributes[key] = value
			evidence[key] = value
		}
	}
	seen := cdxTime(record.timestamp)
	return db.Observation{
		TaskID: taskID, Kind: "endpoint", Canonical: canonical, Method: "",
		Attributes: attributes, Sources: []map[string]any{evidence},
		FirstSeen: seen, LastSeen: seen,
	}, nil
}

type sourceExecution struct {
	runID  int64
	target sourceTarget
}

type sourceExecutionKey struct{}

func withSourceExecution(ctx context.Context, execution sourceExecution) context.Context {
	return context.WithValue(ctx, sourceExecutionKey{}, execution)
}

func sourceExecutionFrom(ctx context.Context) (sourceExecution, bool) {
	execution, ok := ctx.Value(sourceExecutionKey{}).(sourceExecution)
	return execution, ok && execution.runID > 0
}

func sourceHTTPClient(client *http.Client, base *url.URL) *http.Client {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	clone := *client
	if clone.Timeout == 0 {
		clone.Timeout = 30 * time.Second
	}
	originalCheck := client.CheckRedirect
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !sameOrigin(req.URL, base) {
			return errors.New("cross-origin redirect refused")
		}
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		if originalCheck != nil {
			if err := originalCheck(req, via); err != nil {
				return errors.New("redirect refused")
			}
		}
		return nil
	}
	return &clone
}

func sameOrigin(a, b *url.URL) bool {
	schemeA, schemeB := strings.ToLower(a.Scheme), strings.ToLower(b.Scheme)
	hostA, errA := normalizedAuthority(a, schemeA)
	hostB, errB := normalizedAuthority(b, schemeB)
	return errA == nil && errB == nil && schemeA == schemeB && strings.EqualFold(hostA, hostB)
}
