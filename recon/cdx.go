package recon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"obsidra/db"
	"obsidra/requestpolicy"
)

type cdxRecord struct {
	timestamp string
	original  string
	mime      string
	status    string
	digest    string
	length    string
}

type cdxSource struct {
	name   string
	client *http.Client
	base   *url.URL
	fields string
}

func (s *cdxSource) Name() string { return s.name }

func (s *cdxSource) Run(ctx context.Context, store *db.ReconStore, req Request, emit func(db.Observation) error) error {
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
	current, err := store.Current(req.TaskID, s.name, execution.target.host)
	if err != nil || current == nil || current.ID != execution.runID {
		return errors.New("source checkpoint does not match the active run")
	}
	page, hasPage, err := cursorPage(current.Cursor)
	if err != nil {
		return err
	}
	pages, records, accepted, skipped, err := replayCounters(current.Counts)
	if err != nil {
		return errors.New("source checkpoint counts are malformed")
	}
	cursor := cloneMap(current.Cursor)
	for processedPages := 0; processedPages < maxCDXPages; processedPages++ {
		pageRecords, err := s.fetch(ctx, execution.target, req.PageSize, page, hasPage)
		if err != nil {
			if errors.Is(err, errCDXPagePastEnd) {
				// The index ended. Everything committed so far stands and the run is
				// a success; the cursor already points past the last full page.
				return nil
			}
			return err
		}
		observations := make([]db.Observation, 0, len(pageRecords))
		pageSkipped := int64(0)
		for _, record := range pageRecords {
			observation, err := publicObservation(s.name, req.TaskID, record, execution.target)
			if err != nil {
				// ONE unparseable record must not wedge the host: the page is
				// otherwise well-formed and the offending URL is an archive artefact
				// (a crawled URL with a bad percent escape, say). Skipping it and
				// counting it keeps the page committable and the run honest; failing
				// here used to make the same page fail on every retry and resume.
				pageSkipped++
				continue
			}
			if observation.Canonical != "" {
				observations = append(observations, observation)
			}
		}
		nextCursor := map[string]any{}
		if len(pageRecords) >= req.PageSize {
			nextCursor["page"] = strconv.Itoa(page + 1)
		}
		pages++
		records += int64(len(pageRecords))
		accepted += int64(len(observations))
		skipped += pageSkipped
		counts := map[string]any{"pages": pages, "records": records, "accepted": accepted, "skipped": skipped}
		if err := store.CommitBatch(execution.runID, observations, nextCursor, counts); err != nil {
			return errors.New("page observations and next cursor were not committed")
		}
		cursor = nextCursor
		page++
		hasPage = len(cursor) != 0
		if emit != nil {
			for _, observation := range observations {
				if err := emit(observation); err != nil {
					return errors.New("committed observation could not be emitted")
				}
			}
		}
		if len(cursor) == 0 {
			return nil
		}
	}
	return errors.New("source exceeded the bounded page limit")
}

// errCDXPagePastEnd marks a request for the page after the last one. The archive
// providers answer it with HTTP 400, which is the end of the index rather than a
// failure.
var errCDXPagePastEnd = errors.New("cdx: page is past the end of the index")

// cdxRetryBackoff is the wait between bounded retries for transient upstream
// failures (429 and 5xx). Archive providers rate-limit shared egress aggressively:
// in one run every wayback attempt returned 429 and every commoncrawl attempt 504,
// which failed the runs with zero observations. Two retries turn a transient blip
// into a usable run without hammering a provider that is actually throttling.
var cdxRetryBackoff = []time.Duration{time.Second, 3 * time.Second}

// cdxRetryAfterCap bounds a provider's Retry-After hint so a hostile header cannot
// stall the run for hours.
const cdxRetryAfterCap = 30 * time.Second

func (s *cdxSource) fetch(ctx context.Context, target sourceTarget, pageSize, page int, hasPage bool) ([]cdxRecord, error) {
	var lastErr error
	for attempt := 0; attempt <= len(cdxRetryBackoff); attempt++ {
		records, retryAfter, retryable, err := s.fetchPage(ctx, target, pageSize, page, hasPage)
		if err == nil {
			return records, nil
		}
		lastErr = err
		if !retryable || attempt == len(cdxRetryBackoff) {
			break
		}
		delay := cdxRetryBackoff[attempt]
		if retryAfter > 0 {
			delay = retryAfter
		}
		if err := sleepCtx(ctx, delay); err != nil {
			return nil, err
		}
	}
	return nil, lastErr
}

// fetchPage performs one upstream request and reports whether the failure is worth
// retrying (and how long the provider asked us to wait).
func (s *cdxSource) fetchPage(ctx context.Context, target sourceTarget, pageSize, page int, hasPage bool) (records []cdxRecord, retryAfter time.Duration, retryable bool, err error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, false, err
	}
	endpoint := *s.base
	query, err := url.ParseQuery(endpoint.RawQuery)
	if err != nil {
		return nil, 0, false, errors.New("source endpoint configuration is invalid")
	}
	query.Set("url", target.host+"/*")
	query.Set("output", "json")
	query.Set("fl", s.fields)
	query.Set("pageSize", strconv.Itoa(pageSize))
	query.Del("page")
	if hasPage {
		query.Set("page", strconv.Itoa(page))
	}
	endpoint.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, 0, false, errors.New("source request could not be constructed")
	}
	request.Header.Set("Accept", "application/json, application/x-ndjson")
	request.Header.Set("User-Agent", requestpolicy.DefaultAssessmentUserAgent)
	response, err := s.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, false, ctx.Err()
		}
		return nil, 0, true, fmt.Errorf("%s upstream request failed", s.name)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		// Both archive providers count `pageSize` in index BLOCKS, not records, so
		// a page can carry far more rows than asked for and the page AFTER the last
		// one is answered with HTTP 400 rather than an empty body. We only ask for a
		// further page after a full one, so a 400 there means the index ended - not
		// that the run failed. Treating it as failure used to wedge every host with
		// at least `page_size` captures into a permanently failed run.
		if hasPage && response.StatusCode == http.StatusBadRequest {
			return nil, 0, false, errCDXPagePastEnd
		}
		retry := cdxRetryableStatus(response.StatusCode)
		return nil, retryAfterFromHeader(response.Header.Get("Retry-After")), retry, fmt.Errorf("%s upstream returned HTTP %d", s.name, response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxCDXBodyBytes+1))
	if err != nil {
		return nil, 0, false, fmt.Errorf("%s returned an unreadable CDX response", s.name)
	}
	if len(body) > maxCDXBodyBytes {
		return nil, 0, false, fmt.Errorf("%s CDX response is too large", s.name)
	}
	records, err = parseCDX(body)
	if err != nil {
		return nil, 0, false, fmt.Errorf("%s returned malformed CDX response", s.name)
	}
	return records, 0, false, nil
}

func cdxRetryableStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func retryAfterFromHeader(raw string) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || seconds <= 0 {
		return 0
	}
	delay := time.Duration(seconds) * time.Second
	if delay > cdxRetryAfterCap {
		return cdxRetryAfterCap
	}
	return delay
}

func sleepCtx(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func cursorPage(cursor map[string]any) (int, bool, error) {
	if len(cursor) == 0 {
		return 0, false, nil
	}
	value, ok := cursor["page"]
	if !ok || len(cursor) != 1 {
		return 0, false, errors.New("source cursor is malformed")
	}
	var raw string
	switch typed := value.(type) {
	case string:
		raw = typed
	case json.Number:
		raw = typed.String()
	case float64:
		if typed != float64(int64(typed)) {
			return 0, false, errors.New("source cursor page is invalid")
		}
		raw = strconv.FormatInt(int64(typed), 10)
	case int:
		raw = strconv.Itoa(typed)
	case int64:
		raw = strconv.FormatInt(typed, 10)
	default:
		return 0, false, errors.New("source cursor page is invalid")
	}
	page, err := strconv.Atoi(raw)
	if err != nil || page < 0 {
		return 0, false, errors.New("source cursor page is invalid")
	}
	return page, true, nil
}

func replayCounters(counts map[string]any) (pages, records, accepted, skipped int64, err error) {
	for key, destination := range map[string]*int64{"pages": &pages, "records": &records, "accepted": &accepted, "skipped": &skipped} {
		if value, exists := counts[key]; exists {
			parsed, ok := publicCount(value)
			if !ok || parsed < 0 {
				return 0, 0, 0, 0, errors.New("invalid count")
			}
			*destination = parsed
		}
	}
	return pages, records, accepted, skipped, nil
}

func publicCount(value any) (int64, bool) {
	switch typed := value.(type) {
	case float64:
		if typed != float64(int64(typed)) {
			return 0, false
		}
		return int64(typed), true
	case json.Number:
		parsed, err := typed.Int64()
		return parsed, err == nil
	case int:
		return int64(typed), true
	case int64:
		return typed, true
	default:
		return 0, false
	}
}

func parseCDX(body []byte) ([]cdxRecord, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return []cdxRecord{}, nil
	}
	if trimmed[0] == '[' {
		return parseCDXArray(trimmed)
	}
	return parseCDXObjects(trimmed)
}

func parseCDXArray(body []byte) ([]cdxRecord, error) {
	var rows []json.RawMessage
	if err := decodeOneJSON(body, &rows); err != nil || len(rows) == 0 {
		return nil, errors.New("invalid CDX array")
	}
	var header []string
	if err := decodeOneJSON(rows[0], &header); err != nil || !validCDXHeader(header) {
		return nil, errors.New("invalid CDX header")
	}
	indexes := make(map[string]int, len(header))
	for index, name := range header {
		indexes[name] = index
	}
	records := make([]cdxRecord, 0, len(rows)-1)
	for _, raw := range rows[1:] {
		var row []any
		if err := decodeOneJSON(raw, &row); err != nil {
			return nil, errors.New("invalid CDX row")
		}
		values := map[string]any{}
		for name, index := range indexes {
			if index < len(row) {
				values[name] = row[index]
			}
		}
		record, err := recordFromValues(values)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

func parseCDXObjects(body []byte) ([]cdxRecord, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	records := []cdxRecord{}
	for {
		var values map[string]any
		if err := decoder.Decode(&values); err == io.EOF {
			return records, nil
		} else if err != nil || values == nil {
			return nil, errors.New("invalid CDX object")
		}
		record, err := recordFromValues(values)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
}

func decodeOneJSON(body []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return errors.New("trailing JSON content")
	}
	return nil
}

func validCDXHeader(header []string) bool {
	for _, name := range header {
		if name == "original" || name == "url" {
			return true
		}
	}
	return false
}

func recordFromValues(values map[string]any) (cdxRecord, error) {
	original, err := firstString(values, "original", "url")
	if err != nil || strings.TrimSpace(original) == "" {
		return cdxRecord{}, errors.New("CDX record URL is missing or invalid")
	}
	timestamp, err := firstString(values, "timestamp")
	if err != nil {
		return cdxRecord{}, err
	}
	mime, err := firstString(values, "mimetype", "mime")
	if err != nil {
		return cdxRecord{}, err
	}
	status, err := firstString(values, "statuscode", "status")
	if err != nil {
		return cdxRecord{}, err
	}
	digest, err := firstString(values, "digest")
	if err != nil {
		return cdxRecord{}, err
	}
	length, err := firstString(values, "length")
	if err != nil {
		return cdxRecord{}, err
	}
	return cdxRecord{timestamp: timestamp, original: original, mime: mime, status: status, digest: digest, length: length}, nil
}

func firstString(values map[string]any, names ...string) (string, error) {
	for _, name := range names {
		value, exists := values[name]
		if !exists || value == nil {
			continue
		}
		switch typed := value.(type) {
		case string:
			return typed, nil
		case json.Number:
			return typed.String(), nil
		default:
			return "", errors.New("CDX field has an invalid type")
		}
	}
	return "", nil
}
