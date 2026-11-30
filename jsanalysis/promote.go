// Promotion: turning proven JavaScript candidates and selected recon
// observations into real assets through the shared ingestion path. Every
// reference the body evidenced — proven or not — is retained as a recon
// observation with its provenance; only references with a body-evidenced
// HTTP verb and a resolvable HTTP(S) origin may become assets, and every
// deliberate non-promotion is reported as an explicitly typed outcome
// instead of a silent skip or a false success. No promotion path ever
// invents an HTTP method, fetches a reference, or echoes a JavaScript body
// or secret value.

package jsanalysis

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"obsidra/db"
	"obsidra/ingest"
)

// Stable reason codes carried by Unpromoted entries. Callers match on the
// code; Detail stays a public English explanation.
const (
	// ReasonUnprovenMethod marks a reference whose HTTP verb was never
	// evidenced, so promotion refuses to invent one.
	ReasonUnprovenMethod = "unproven_method"
	// ReasonHostlessURL marks a reference with no resolvable absolute origin.
	ReasonHostlessURL = "hostless_url"
	// ReasonIneligibleURL marks a representable reference that is not an
	// HTTP(S) endpoint URL (for example a WebSocket scheme or credentials).
	ReasonIneligibleURL = "ineligible_url"
	// ReasonUnknownKind marks an observation whose kind has no asset mapping.
	ReasonUnknownKind = "unknown_kind"
	// ReasonMissingObservation marks a selected id that does not exist in the
	// requested observation scope.
	ReasonMissingObservation = "missing_observation"
	// ReasonAssetGate marks a reference the shared asset gate forbade.
	ReasonAssetGate = "asset_gate"
	// ReasonInsertFailed marks a reference whose asset upsert failed.
	ReasonInsertFailed = "insert_failed"
)

// Unpromoted kinds: whether the entry describes an analysis candidate or a
// recon observation.
const (
	unpromotedCandidate   = "candidate"
	unpromotedObservation = "observation"
)

// Unpromoted is one candidate or observation that promotion deliberately did
// not turn into an asset. URL is the sanitized public identity (credentials
// stripped), never a raw body excerpt; Method is the verb as seen, possibly
// empty; Index is the position in the caller's list.
type Unpromoted struct {
	Kind   string `json:"kind"`
	Index  int    `json:"index"`
	ID     int64  `json:"id,omitempty"`
	URL    string `json:"url,omitempty"`
	Method string `json:"method,omitempty"`
	Reason string `json:"reason"`
	Detail string `json:"detail"`
}

// Outcome is the promotion result: the shared ingestion batch outcome for
// everything that was actually inserted, plus the public warnings and every
// candidate or observation that was explicitly not promoted. Results keep
// the order of the references that were sent to ingestion, and
// len(Results)+len(Errors) == that sent count, exactly like ingest.Outcome.
type Outcome struct {
	ingest.Outcome
	Warnings   []string
	Unpromoted []Unpromoted
}

// urlEligibility classifies one reference for endpoint promotion. identity
// is the sanitized public form (credentials stripped, normalized like the
// asset store); hosted reports whether the reference identifies an
// HTTP(S) endpoint with a resolvable origin; hostless distinguishes a
// missing origin from an ineligible one; canonical is the normalized
// absolute URL of a hosted reference.
type urlEligibility struct {
	identity  string
	hosted    bool
	hostless  bool
	canonical string
}

// classifyEndpointURL normalizes one reference the way the shared asset
// store does (lowercase scheme and host, no fragment, root-path trim) and
// reports whether it can identify an endpoint asset. An unresolved relative
// reference has no origin of its own, so promoting it would fabricate one;
// it is hostless and never inserted. A URL carrying user credentials is
// ineligible and is only ever reported in sanitized form.
func classifyEndpointURL(raw string) urlEligibility {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return urlEligibility{hostless: true}
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return urlEligibility{hostless: true}
	}
	creds := parsed.User != nil
	if creds {
		parsed.User = nil
	}
	scheme := strings.ToLower(parsed.Scheme)
	if parsed.Scheme == "" || parsed.Host == "" {
		return urlEligibility{hostless: true, identity: parsed.String()}
	}
	parsed.Scheme = scheme
	parsed.Host = strings.ToLower(parsed.Host)
	parsed.Fragment = ""
	parsed.RawFragment = ""
	identity := parsed.String()
	if scheme != "http" && scheme != "https" {
		return urlEligibility{identity: identity}
	}
	if creds {
		return urlEligibility{identity: identity}
	}
	canonical := parsed.String()
	if parsed.Path == "/" && parsed.RawQuery == "" {
		canonical = strings.TrimSuffix(canonical, "/")
	}
	return urlEligibility{identity: identity, hosted: true, canonical: canonical}
}

// promotionTaskID converts the ingestion task context into the nullable
// observation scope: task 0 means global rows, exactly like the ingestion
// contract.
func promotionTaskID(taskID int64) *int64 {
	if taskID <= 0 {
		return nil
	}
	id := taskID
	return &id
}

// candidateEvidence builds the deterministic source-evidence object for one
// analysis candidate. The exact same object replays as a no-op under the
// Task 1 evidence semantics, so re-promoting an unchanged result never
// inflates seen_count. It carries pointers and citations only.
func candidateEvidence(result Result, candidate Candidate) map[string]any {
	analyzer := strings.TrimSpace(result.Analysis.Analyzer)
	if analyzer == "" {
		analyzer = AnalyzerName
	}
	version := strings.TrimSpace(result.Analysis.Version)
	if version == "" {
		version = DefaultAnalyzerVersion
	}
	evidence := map[string]any{
		"source":   AnalyzerName,
		"analyzer": analyzer,
		"version":  version,
		"file_url": result.File.URL,
		"line":     candidate.Line,
	}
	if sha := strings.ToLower(strings.TrimSpace(result.File.SHA256)); sha != "" {
		evidence["file_sha256"] = sha
	}
	if result.File.ID > 0 {
		evidence["file_id"] = result.File.ID
	}
	return evidence
}

// candidateObservation renders the durable observation row for one hosted
// candidate. Attributes keep the URL and the literal parameters so a later
// PromoteObservations call can promote this row without the analysis result.
func candidateObservation(taskID *int64, canonical, method string, params []map[string]any, evidence map[string]any) db.Observation {
	attributes := map[string]any{"url": canonical}
	if len(params) > 0 {
		attributes["params"] = params
	}
	return db.Observation{
		TaskID:     taskID,
		Kind:       "endpoint",
		Canonical:  canonical,
		Method:     method,
		Attributes: attributes,
		Sources:    []map[string]any{evidence},
	}
}

// observationParams recovers the literal parameters an observation retained
// in its attributes, preserving order. Malformed entries are skipped, never
// fabricated.
func observationParams(obs db.Observation) []map[string]any {
	raw, ok := obs.Attributes["params"].([]any)
	if !ok {
		return nil
	}
	params := make([]map[string]any, 0, len(raw))
	for _, entry := range raw {
		if param, ok := entry.(map[string]any); ok {
			params = append(params, param)
		}
	}
	return params
}

// anchorRecorder wraps the caller's anchor callback so a lineage failure is
// reported as a public warning instead of vanishing into the best-effort
// ingestion contract. Insert still sees a callback and still calls it once
// per successful asset.
func anchorRecorder(req *ingest.Request, warnings *[]string) {
	if req.Anchor == nil {
		return
	}
	caller := req.Anchor
	req.Anchor = func(assetID int64) error {
		if err := caller(assetID); err != nil {
			*warnings = append(*warnings, fmt.Sprintf("The lineage anchor for asset %d was not recorded: %v.", assetID, err))
		}
		return nil
	}
}

// ingestFailureReason maps one per-item ingestion error to a stable reason
// code: the shared gate's rejections end with a fixed marker, anything else
// is an upsert failure.
func ingestFailureReason(message string) string {
	if strings.HasSuffix(message, "insertion is forbidden") {
		return ReasonAssetGate
	}
	return ReasonInsertFailed
}

func ingestFailureDetail(reason, message string) string {
	if reason == ReasonAssetGate {
		return fmt.Sprintf("The asset gate rejected the reference: %s.", message)
	}
	return fmt.Sprintf("The asset upsert failed: %s.", message)
}

// batchRef is one reference that was sent to ingestion, kept with the
// observation row it must link to (0 when the observation could not be
// recorded, so no link is attempted).
type batchRef struct {
	index     int
	obsID     int64
	canonical string
	method    string
}

// settleBatch walks the ingestion outcome in item order: every per-item
// failure becomes a typed unpromoted entry carrying the shared path's own
// reason, and every success links its observation to the inserted asset.
// A link is attempted only when both sides exist, so a failure can never
// leave a partial link behind.
func settleBatch(out *Outcome, kind string, batch []batchRef, outcome ingest.Outcome, link func(obsID, assetID int64) error) {
	success := 0
	for i, ref := range batch {
		if message, ok := outcome.Errors[strconv.Itoa(i)]; ok {
			reason := ingestFailureReason(message)
			entry := Unpromoted{
				Kind:   kind,
				Index:  ref.index,
				URL:    ref.canonical,
				Method: ref.method,
				Reason: reason,
				Detail: ingestFailureDetail(reason, message),
			}
			if kind == unpromotedObservation {
				entry.ID = ref.obsID
			}
			out.Unpromoted = append(out.Unpromoted, entry)
			continue
		}
		if success >= len(outcome.Results) {
			out.Warnings = append(out.Warnings, fmt.Sprintf("The insertion outcome for %q was incomplete, so its link was not recorded.", ref.canonical))
			break
		}
		result := outcome.Results[success]
		success++
		if ref.obsID > 0 && result.ID > 0 {
			if err := link(ref.obsID, result.ID); err != nil {
				out.Warnings = append(out.Warnings, fmt.Sprintf("The promoted asset link for observation %d was not recorded: %v.", ref.obsID, err))
			}
		}
	}
}

// PromoteCandidates turns one analysis result into endpoint assets through
// the shared ingestion path. Only candidates with a body-evidenced HTTP verb
// and a resolvable HTTP(S) origin are inserted — a candidate with an empty
// method never reaches ingest.Insert, because promotion never invents verbs.
// Every hosted candidate is retained as a recon observation carrying its
// JavaScript provenance; proven candidates that pass the asset gate are
// durably linked to their asset through LinkPromotedAsset, which makes
// re-promoting the same result idempotent. The returned error is reserved
// for unusable requests (nil stores, a cancelled context); every deliberate
// non-promotion and per-item failure is reported in the outcome.
func PromoteCandidates(ctx context.Context, store *db.ReconStore, result Result, req ingest.Request) (Outcome, error) {
	if store == nil {
		return Outcome{}, errors.New("jsanalysis: the recon store is not initialized")
	}
	if req.Store == nil {
		return Outcome{}, errors.New("jsanalysis: the asset store is not initialized")
	}
	if err := ctx.Err(); err != nil {
		return Outcome{}, fmt.Errorf("jsanalysis: promotion was cancelled: %w", err)
	}
	out := Outcome{}
	anchorRecorder(&req, &out.Warnings)
	taskID := promotionTaskID(req.TaskID)

	var batch []batchRef
	items := make([]ingest.Item, 0, len(result.Candidates))
	for index, candidate := range result.Candidates {
		eligibility := classifyEndpointURL(candidate.URL)
		if !eligibility.hosted {
			reason, detail := ReasonHostlessURL, fmt.Sprintf("The reference %q has no resolvable origin, so it cannot identify an asset.", eligibility.identity)
			if !eligibility.hostless {
				reason = ReasonIneligibleURL
				detail = fmt.Sprintf("The reference %q is not an HTTP(S) endpoint URL, so it cannot become an endpoint asset.", eligibility.identity)
			}
			out.Unpromoted = append(out.Unpromoted, Unpromoted{
				Kind: unpromotedCandidate, Index: index, URL: eligibility.identity, Method: candidate.Method,
				Reason: reason, Detail: detail,
			})
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(candidate.Method))
		// Every hosted candidate stays durably recorded as an observation,
		// proven or not, so unproven routes are retained instead of hidden.
		obs, obsErr := store.Upsert(candidateObservation(taskID, eligibility.canonical, method, candidate.Params, candidateEvidence(result, candidate)))
		if obsErr != nil {
			out.Warnings = append(out.Warnings, fmt.Sprintf("The observation for %q was not recorded: %v.", eligibility.canonical, obsErr))
		}
		if !validMethods[method] {
			out.Unpromoted = append(out.Unpromoted, Unpromoted{
				Kind: unpromotedCandidate, Index: index, URL: eligibility.canonical, Method: candidate.Method,
				Reason: ReasonUnprovenMethod,
				Detail: fmt.Sprintf("The candidate %q carries no evidenced HTTP verb, so it stays an observation and is never inserted.", eligibility.canonical),
			})
			continue
		}
		var obsID int64
		if obsErr == nil {
			obsID = obs.ID
		}
		batch = append(batch, batchRef{index: index, obsID: obsID, canonical: eligibility.canonical, method: method})
		items = append(items, ingest.Item{Type: "endpoint", URL: eligibility.canonical, Method: method, Params: candidate.Params})
	}

	batchOutcome, err := ingest.Insert(req, items)
	out.Outcome = batchOutcome
	if err != nil {
		return out, fmt.Errorf("jsanalysis: asset insertion failed: %w", err)
	}
	settleBatch(&out, unpromotedCandidate, batch, batchOutcome, store.LinkPromotedAsset)
	return out, nil
}

// PromoteObservations promotes selected recon observations into assets
// through the shared ingestion path. ids select rows within the requested
// observation scope (nil taskID reads global rows); an id outside that scope
// is reported as missing rather than promoted from another task's evidence.
// Only endpoint observations carrying an evidenced HTTP verb and a
// resolvable HTTP(S) canonical are inserted — promotion never invents a
// verb — and LinkPromotedAsset runs only for successfully inserted ids, so
// a gate rejection or upsert failure leaves the observation exactly as it
// was. The returned error is reserved for unusable requests (nil stores, a
// cancelled context, an unreadable observation scope); every deliberate
// non-promotion and per-item failure is reported in the outcome.
func PromoteObservations(ctx context.Context, store *db.ReconStore, taskID *int64, req ingest.Request, ids []int64) (Outcome, error) {
	if store == nil {
		return Outcome{}, errors.New("jsanalysis: the recon store is not initialized")
	}
	if req.Store == nil {
		return Outcome{}, errors.New("jsanalysis: the asset store is not initialized")
	}
	if err := ctx.Err(); err != nil {
		return Outcome{}, fmt.Errorf("jsanalysis: promotion was cancelled: %w", err)
	}
	observations, err := store.ListObservations(taskID, "")
	if err != nil {
		return Outcome{}, fmt.Errorf("jsanalysis: listing observations failed: %w", err)
	}
	byID := make(map[int64]db.Observation, len(observations))
	for _, obs := range observations {
		byID[obs.ID] = obs
	}

	out := Outcome{}
	anchorRecorder(&req, &out.Warnings)
	var batch []batchRef
	items := make([]ingest.Item, 0, len(ids))
	for index, id := range ids {
		obs, found := byID[id]
		if id <= 0 || !found {
			out.Unpromoted = append(out.Unpromoted, Unpromoted{
				Kind: unpromotedObservation, Index: index, ID: id, Reason: ReasonMissingObservation,
				Detail: fmt.Sprintf("Observation %d was not found in the requested scope, so nothing was promoted.", id),
			})
			continue
		}
		if strings.TrimSpace(obs.Kind) != "endpoint" {
			out.Unpromoted = append(out.Unpromoted, Unpromoted{
				Kind: unpromotedObservation, Index: index, ID: obs.ID, URL: obs.Canonical, Method: obs.Method,
				Reason: ReasonUnknownKind,
				Detail: fmt.Sprintf("Observation %d has kind %q, which has no asset mapping, so nothing was promoted.", obs.ID, obs.Kind),
			})
			continue
		}
		eligibility := classifyEndpointURL(obs.Canonical)
		if !eligibility.hosted {
			reason, detail := ReasonHostlessURL, fmt.Sprintf("Observation %d has no resolvable origin, so it cannot identify an asset.", obs.ID)
			if !eligibility.hostless {
				reason = ReasonIneligibleURL
				detail = fmt.Sprintf("Observation %d is not an HTTP(S) endpoint URL, so it cannot become an endpoint asset.", obs.ID)
			}
			out.Unpromoted = append(out.Unpromoted, Unpromoted{
				Kind: unpromotedObservation, Index: index, ID: obs.ID, URL: eligibility.identity, Method: obs.Method,
				Reason: reason, Detail: detail,
			})
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(obs.Method))
		if !validMethods[method] {
			out.Unpromoted = append(out.Unpromoted, Unpromoted{
				Kind: unpromotedObservation, Index: index, ID: obs.ID, URL: eligibility.canonical, Method: obs.Method,
				Reason: ReasonUnprovenMethod,
				Detail: fmt.Sprintf("Observation %d (%q) carries no evidenced HTTP verb, and promotion never invents one, so it stays an observation.", obs.ID, eligibility.canonical),
			})
			continue
		}
		batch = append(batch, batchRef{index: index, obsID: obs.ID, canonical: eligibility.canonical, method: method})
		items = append(items, ingest.Item{Type: "endpoint", URL: eligibility.canonical, Method: method, Params: observationParams(obs)})
	}

	batchOutcome, err := ingest.Insert(req, items)
	out.Outcome = batchOutcome
	if err != nil {
		return out, fmt.Errorf("jsanalysis: asset insertion failed: %w", err)
	}
	settleBatch(&out, unpromotedObservation, batch, batchOutcome, store.LinkPromotedAsset)
	return out, nil
}
