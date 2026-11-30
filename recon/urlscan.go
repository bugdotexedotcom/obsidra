package recon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"obsidra/db"
)

const defaultURLScanBaseURL = "https://urlscan.io"

// newURLScanSource builds the adapter over a configured endpoint.
func newURLScanSource(client *http.Client, base *url.URL, apiKey string) Source {
	return &urlscanSource{client: client, base: base, apiKey: strings.TrimSpace(apiKey)}
}

// urlscanSource is the URLScan.io adapter (spec Phase 5). It is a SEARCH source, not
// an index like the CDX providers: results are task metadata for scans that a page
// appeared in, paginated with an opaque `search_after` cursor rather than page
// numbers, and every call needs an API key.
type urlscanSource struct {
	client *http.Client
	base   *url.URL
	apiKey string
}

// maxURLScanBodyBytes bounds one response. URLScan paginates by size, but a hostile
// or broken endpoint must not be able to stream unbounded JSON into memory.
const maxURLScanBodyBytes = 8 << 20

func (s *urlscanSource) Name() string { return "urlscan" }

// urlscanResponse is the subset of /api/v1/search/ this adapter uses.
type urlscanResponse struct {
	Results []urlscanResult `json:"results"`
	HasMore bool            `json:"has_more"`
	Next    string          `json:"next"`
}

type urlscanResult struct {
	Page struct {
		URL    string `json:"url"`
		Domain string `json:"domain"`
	} `json:"page"`
	Task struct {
		Time string `json:"time"`
	} `json:"task"`
	ID string `json:"_id"`
}

func (s *urlscanSource) Run(ctx context.Context, store *db.ReconStore, req Request, emit func(db.Observation) error) error {
	execution, ok := sourceExecutionFrom(ctx)
	if !ok || store == nil {
		return errors.New("source execution or store is not configured")
	}
	if req.PageSize == 0 {
		req.PageSize = defaultPageSize
	}
	if req.PageSize < 0 || req.PageSize > maxPageSize {
		return errors.New("recon page size is outside the supported bounds")
	}
	current, err := store.Current(req.TaskID, s.Name(), execution.target.host)
	if err != nil || current == nil || current.ID != execution.runID {
		return errors.New("source checkpoint does not match the active run")
	}
	pages, records, accepted, skipped, err := replayCounters(current.Counts)
	if err != nil {
		return errors.New("source checkpoint counts are malformed")
	}
	cursor, err := urlscanCursor(current.Cursor)
	if err != nil {
		return err
	}
	for processedPages := 0; processedPages < maxCDXPages; processedPages++ {
		page, err := s.fetch(ctx, execution.target, req.PageSize, cursor)
		if err != nil {
			return err
		}
		observations := make([]db.Observation, 0, len(page.Results))
		pageSkipped := int64(0)
		for _, result := range page.Results {
			observation, err := urlscanObservation(req.TaskID, result, execution.target)
			if err != nil {
				// ONE malformed result must not wedge the host, exactly as the CDX
				// adapter treats an unparseable archive record.
				pageSkipped++
				continue
			}
			if observation.Canonical != "" {
				observations = append(observations, observation)
			}
		}
		nextCursor := map[string]any{}
		// URLScan hands back the cursor for the NEXT page. It is opaque: never
		// constructed, never guessed.
		if page.HasMore && strings.TrimSpace(page.Next) != "" {
			nextCursor["search_after"] = page.Next
		}
		pages++
		records += int64(len(page.Results))
		accepted += int64(len(observations))
		skipped += pageSkipped
		counts := map[string]any{"pages": pages, "records": records, "accepted": accepted, "skipped": skipped}
		if err := store.CommitBatch(execution.runID, observations, nextCursor, counts); err != nil {
			return errors.New("page observations and next cursor were not committed")
		}
		if emit != nil {
			for _, observation := range observations {
				if err := emit(observation); err != nil {
					return errors.New("committed observation could not be emitted")
				}
			}
		}
		if len(nextCursor) == 0 {
			return nil
		}
		cursor = nextCursor["search_after"].(string)
	}
	return errors.New("source exceeded the bounded page limit")
}

// urlscanCursor reads the opaque search-after cursor out of a committed checkpoint.
func urlscanCursor(raw map[string]any) (string, error) {
	if raw == nil {
		return "", nil
	}
	value, present := raw["search_after"]
	if !present {
		return "", nil
	}
	asString, ok := value.(string)
	if !ok {
		return "", errors.New("source checkpoint cursor is malformed")
	}
	return asString, nil
}

func (s *urlscanSource) fetch(ctx context.Context, target sourceTarget, pageSize int, cursor string) (urlscanResponse, error) {
	if err := ctx.Err(); err != nil {
		return urlscanResponse{}, err
	}
	if strings.TrimSpace(s.apiKey) == "" {
		return urlscanResponse{}, errors.New("urlscan requires an API key; set urlscan_api_key in the instance settings")
	}
	endpoint := *s.base
	endpoint.Path = strings.TrimSuffix(endpoint.Path, "/") + "/api/v1/search/"
	query := url.Values{}
	// domain: matches the exact host URLScan recorded, which is the scope rule this
	// adapter applies too (subdomains are separate targets).
	query.Set("q", "domain:"+target.host)
	query.Set("size", strconv.Itoa(pageSize))
	if cursor != "" {
		query.Set("search_after", cursor)
	}
	endpoint.RawQuery = query.Encode()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return urlscanResponse{}, errors.New("urlscan request could not be built")
	}
	request.Header.Set("api-key", s.apiKey)
	request.Header.Set("Accept", "application/json")
	response, err := s.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return urlscanResponse{}, ctx.Err()
		}
		return urlscanResponse{}, errors.New("urlscan upstream request failed")
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden:
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return urlscanResponse{}, errors.New("urlscan rejected the API key")
	case response.StatusCode == http.StatusTooManyRequests:
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return urlscanResponse{}, errors.New("urlscan rate limit reached; retry later")
	case response.StatusCode < 200 || response.StatusCode >= 300:
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return urlscanResponse{}, fmt.Errorf("urlscan upstream returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxURLScanBodyBytes+1))
	if err != nil {
		return urlscanResponse{}, errors.New("urlscan returned an unreadable response")
	}
	if len(body) > maxURLScanBodyBytes {
		return urlscanResponse{}, errors.New("urlscan response is too large")
	}
	var decoded urlscanResponse
	if err := json.Unmarshal(body, &decoded); err != nil {
		return urlscanResponse{}, errors.New("urlscan returned a malformed response")
	}
	return decoded, nil
}

// urlscanObservation converts one search result into a public observation. The HTTP
// verb is unknown - URLScan reports the page, not the request - so Method stays empty
// and the row is an endpoint observation, never a promoted asset.
func urlscanObservation(taskID *int64, result urlscanResult, target sourceTarget) (db.Observation, error) {
	canonical, err := normalizeCDXURL(result.Page.URL, target)
	if err != nil || canonical == "" {
		return db.Observation{}, err
	}
	// URLScan records the domain it attributed the page to. A result whose domain is
	// not the exact target is a search-side match (a redirect, a shared asset) and is
	// not in scope.
	if domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(result.Page.Domain), ".")); domain != "" &&
		!strings.EqualFold(domain, target.host) {
		return db.Observation{}, nil
	}
	attributes := map[string]any{"url": canonical}
	evidence := map[string]any{"source": "urlscan", "original_url": result.Page.URL}
	if strings.TrimSpace(result.ID) != "" {
		evidence["digest"] = strings.TrimSpace(result.ID)
		attributes["urlscan_result"] = strings.TrimSpace(result.ID)
	}
	seen := cdxTime(result.Task.Time)
	if !seen.IsZero() {
		attributes["timestamp"] = seen.Format("20060102150405")
		evidence["timestamp"] = seen.Format("20060102150405")
	}
	return db.Observation{
		TaskID: taskID, Kind: "endpoint", Canonical: canonical, Method: "",
		Attributes: attributes, Sources: []map[string]any{evidence},
		FirstSeen: seen, LastSeen: seen,
	}, nil
}
