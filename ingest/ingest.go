// Package ingest holds the shared task-aware asset insertion path: the asset
// gate (intercept first, then allow), the per-type upsert switch, task
// provenance (source/summary/source-node), the per-asset lineage anchor
// callback, and conservative auto-scope. Both the agent insert_assets tool
// and the HTTP asset API delegate here so their write semantics cannot drift
// apart. Caller-specific concerns (result index mapping and worker write
// counters) stay at the caller; the anchoring policy is supplied by the
// caller through Request.Anchor and invoked by Insert itself.
package ingest

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"obsidra/db"
)

// Item is one element of an insert batch (the existing asset input shape).
type Item struct {
	Type string `json:"type"` // root_domain|ip|subdomain|app|service|endpoint

	// ---- root_domain / subdomain ----
	Domain      string   `json:"domain"`
	ICP         string   `json:"icp"`
	RecordType  string   `json:"record_type"`
	RecordValue []string `json:"record_value"`

	// ---- ip ----
	IP           string           `json:"ip"`
	BoundDomains []string         `json:"bound_domains"`
	OpenPorts    []db.PortService `json:"open_ports"`

	// ---- app ----
	AppName     string `json:"app_name"`
	BundleID    string `json:"bundle_id"`
	Category    string `json:"category"`
	Description string `json:"description"`
	AppICP      string `json:"app_icp"`
	CompanyID   *int64 `json:"company_id"` // explicit company link (app only; others auto-attribute via scope)

	// ---- service (http) ----
	URL           string           `json:"url"`
	Technologies  []string         `json:"technologies"`
	StatusCode    *int             `json:"status_code"`
	ContentLength *int64           `json:"content_length"`
	PageTitle     string           `json:"page_title"`
	FaviconMMH3   string           `json:"favicon_mmh3"`
	Auth          []map[string]any `json:"auth"`
	ServiceName   string           `json:"service_name"`
	ServiceIP     string           `json:"service_ip"` // optional enrichment IP

	// ---- service (other) ----
	Port  int    `json:"port"`
	Proto string `json:"proto"`

	// ---- endpoint ----
	Method string           `json:"method"`
	Params []map[string]any `json:"params"`
}

// Request carries the per-call context for one Insert batch. TaskID=0 means
// "no task context": assets are upserted globally and every task side effect
// (task ids, provenance, auto-scope) is skipped. OwnerNode is the exploration
// node recorded as the provenance source node (0 = none). Worker names the
// writer ("agent" from the insert_assets tool, "api" from the HTTP API) and
// selects the source summary. Anchor, when set, is invoked once for every
// successfully inserted asset ID — after the upsert, alongside the task
// provenance. It is best-effort lineage bookkeeping exactly like the
// provenance write: an error is ignored so a lineage hiccup can never
// misreport an inserted asset as failed. The caller owns the anchoring
// policy (the agent tool anchors its owner node; recon/JavaScript promotion
// anchor the exploration node they were given).
type Request struct {
	Store     *db.AssetStore
	TaskID    int64
	OwnerNode int64
	Worker    string
	// NoAutoScope stops the conservative task-scope widening that an explicitly
	// inserted asset normally performs. A source that derives assets from data it
	// merely OBSERVED - JavaScript promotion is the case - must not widen the
	// task's scope: a third-party host found in a bundle is evidence, not a
	// target the operator authorised.
	NoAutoScope bool
	Anchor      func(assetID int64) error
}

// Result is one successfully inserted (or deduplicated) asset.
type Result struct {
	ID   int64
	Type string
}

// Outcome reports the batch: Results in item order (only for items that
// succeeded) and Errors keyed by the decimal string of the item index for
// every item that was rejected (gate, unknown type, or upsert failure).
// len(Results)+len(Errors) == len(items), so a caller can rebuild the
// original indices by walking items and consuming Results in order.
type Outcome struct {
	Results []Result
	Errors  map[string]string
}

// interceptCandidates extracts the domain/IP/URL candidate strings of one asset input item, for asset interception matching.
// The URL's host is split out and classified too, so service/endpoint assets that "only carry a URL" can still be matched by domain/IP rules.
func interceptCandidates(item Item) (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	add(&domains, item.Domain)
	for _, d := range item.BoundDomains {
		add(&domains, d)
	}
	add(&ips, item.IP)
	add(&ips, item.ServiceIP)
	add(&urls, item.URL)
	if item.URL != "" {
		host := ""
		if u, err := url.Parse(item.URL); err == nil {
			host = u.Hostname()
		} else {
			// url.Parse rejects some malformed-but-usable URLs (an invalid port such as
			// https://blocked.example:x/path). Skipping the host in that case made the
			// gate blind: the block rule never saw the domain and the asset was
			// inserted, which the review's own repro showed. Extract the host lexically
			// instead, so a malformed port cannot smuggle a blocked host through.
			host = lexicalURLHost(item.URL)
		}
		if host != "" {
			if net.ParseIP(host) != nil {
				add(&ips, host)
			} else {
				add(&domains, host)
			}
		}
	}
	return domains, ips, urls
}

// lexicalURLHost extracts the host from a URL string without validating it, for the
// strings url.Parse refuses. It strips the scheme, any userinfo, a bracketed IPv6
// literal and a port; it returns "" when no host can be identified at all, so a
// candidate is never invented.
func lexicalURLHost(raw string) string {
	rest := strings.TrimSpace(raw)
	if index := strings.Index(rest, "://"); index >= 0 {
		rest = rest[index+3:]
	}
	if cut := strings.IndexAny(rest, "/?#"); cut >= 0 {
		rest = rest[:cut]
	}
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		rest = rest[at+1:]
	}
	if strings.HasPrefix(rest, "[") {
		if end := strings.Index(rest, "]"); end > 0 {
			return rest[1:end]
		}
		return ""
	}
	if colon := strings.Index(rest, ":"); colon >= 0 {
		rest = rest[:colon]
	}
	return strings.TrimSuffix(strings.TrimSpace(rest), ".")
}

// identityCandidates returns the candidates that describe WHAT IS BEING INSERTED,
// as opposed to associations the caller attached to it. The allow (whitelist) gate
// must judge these: otherwise an out-of-scope URL or IP satisfies a whitelist just
// by carrying an allowed hostname in its `domain` or `bound_domains` field - the
// stored asset is still the out-of-scope one. Block rules keep looking at every
// candidate, which is the conservative direction.
func identityCandidates(item Item) (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	switch strings.TrimSpace(item.Type) {
	case "endpoint", "service":
		// The URL is the identity; its host is what scope is about.
		if strings.TrimSpace(item.URL) != "" {
			add(&urls, item.URL)
			if u, err := url.Parse(item.URL); err == nil {
				if h := u.Hostname(); h != "" {
					if net.ParseIP(h) != nil {
						add(&ips, h)
					} else {
						add(&domains, h)
					}
				}
			}
		} else if strings.TrimSpace(item.Type) == "service" {
			// Non-HTTP services (UpsertOtherService) have no URL; their domain is their identity.
			add(&domains, item.Domain)
		}
		add(&ips, item.IP)
		add(&ips, item.ServiceIP)
	case "ip":
		add(&ips, item.IP)
		add(&ips, item.ServiceIP)
	default:
		// root_domain, subdomain, app and anything domain-shaped.
		add(&domains, item.Domain)
	}
	return domains, ips, urls
}

// inputLabel returns a short identifier for one asset about to be inserted, used in the interception message.
func inputLabel(item Item) string {
	typ := strings.TrimSpace(item.Type)
	var target string
	switch {
	case strings.TrimSpace(item.Domain) != "":
		target = strings.TrimSpace(item.Domain)
	case strings.TrimSpace(item.URL) != "":
		target = strings.TrimSpace(item.URL)
	case strings.TrimSpace(item.IP) != "":
		target = strings.TrimSpace(item.IP)
	case strings.TrimSpace(item.ServiceIP) != "":
		target = strings.TrimSpace(item.ServiceIP)
	default:
		target = "(unknown)"
	}
	if typ != "" {
		return fmt.Sprintf("[%s] %s", typ, target)
	}
	return target
}

// sourceSummary returns the task provenance summary for the worker.
func sourceSummary(worker string, ownerNode int64) string {
	if worker == "api" {
		return "registered via the asset API"
	}
	if ownerNode > 0 {
		return fmt.Sprintf("registered by Worker intent #%d through insert_assets", ownerNode)
	}
	return "registered by Agent through insert_assets"
}

// Insert batch-registers assets, preserving the historic insert_assets
// semantics: the gate runs before any upsert, a rejected item never reaches
// the store, and every failure is reported per item (by index) without
// aborting the batch. A non-nil error is returned when the request itself is
// unusable (no store) or when asset gate rules cannot be loaded (fail closed).
func Insert(req Request, items []Item) (Outcome, error) {
	out := Outcome{Errors: map[string]string{}}
	if req.Store == nil {
		return out, fmt.Errorf("ingest: asset store is not initialized")
	}

	// Asset gate rules are loaded once; fail closed if loading fails so a DB
	// error can never bypass block or allow rules.
	// Intercept rules = global ∪ task-level block; allow rules = task-level allow.
	blockRules, err := req.Store.ListAssetInterceptRules()
	if err != nil {
		return out, fmt.Errorf("ingest: load asset intercept rules: %w", err)
	}
	var allowRules []db.AssetInterceptRule
	if req.TaskID > 0 {
		tb, ta, err := req.Store.TaskInterceptRulesSplit(req.TaskID)
		if err != nil {
			return out, fmt.Errorf("ingest: load task %d intercept rules: %w", req.TaskID, err)
		}
		blockRules = append(blockRules, tb...)
		allowRules = ta
	}

	for i, item := range items {
		// Asset gate: intercept first, then allow; a rejected asset must not be inserted (skip Upsert and the side effects after it).
		domains, ips, urls := interceptCandidates(item)
		// A block rule hits on ANY candidate (conservative). The whitelist is judged
		// on the item's identity only, so a decoy `domain`/`bound_domains` cannot
		// smuggle an out-of-scope URL or IP past it.
		if d := db.EvaluateAssetGate(blockRules, nil, domains, ips, urls); !d.Allowed {
			out.Errors[strconv.Itoa(i)] = fmt.Sprintf("asset %s %s, insertion is forbidden", inputLabel(item), d.Reason)
			continue
		}
		idDomains, idIPs, idURLs := identityCandidates(item)
		if d := db.EvaluateAssetGate(nil, allowRules, idDomains, idIPs, idURLs); !d.Allowed {
			out.Errors[strconv.Itoa(i)] = fmt.Sprintf("asset %s %s, insertion is forbidden", inputLabel(item), d.Reason)
			continue
		}

		typ := strings.TrimSpace(item.Type)
		var id int64
		var err error

		switch typ {
		case "root_domain":
			id, err = req.Store.UpsertRootDomain(db.UpsertRootDomainReq{
				Domain: item.Domain,
				ICP:    item.ICP,
				TaskID: req.TaskID,
			})

		case "ip":
			id, err = req.Store.UpsertIP(db.UpsertIPReq{
				IP:           item.IP,
				BoundDomains: item.BoundDomains,
				OpenPorts:    item.OpenPorts,
				TaskID:       req.TaskID,
			})

		case "subdomain":
			id, err = req.Store.UpsertSubdomain(db.UpsertSubdomainReq{
				Domain:      item.Domain,
				RecordType:  item.RecordType,
				RecordValue: item.RecordValue,
				ICP:         item.ICP,
				TaskID:      req.TaskID,
			})

		case "app":
			id, err = req.Store.UpsertApp(db.UpsertAppReq{
				Name:        item.AppName,
				BundleID:    item.BundleID,
				Category:    item.Category,
				Description: item.Description,
				ICP:         item.AppICP,
				CompanyID:   item.CompanyID,
				TaskID:      req.TaskID,
			})

		case "service":
			// distinguish HTTP vs other by presence of url
			if item.URL != "" {
				// the caller may send "ip" or "service_ip" for the enrichment IP; accept both
				svcIP := item.ServiceIP
				if svcIP == "" {
					svcIP = item.IP
				}
				id, err = req.Store.UpsertHTTPService(db.UpsertHTTPServiceReq{
					URL:           item.URL,
					Technologies:  item.Technologies,
					StatusCode:    item.StatusCode,
					ContentLength: item.ContentLength,
					PageTitle:     item.PageTitle,
					FaviconMMH3:   item.FaviconMMH3,
					Auth:          item.Auth,
					IP:            svcIP,
					TaskID:        req.TaskID,
				})
			} else {
				id, err = req.Store.UpsertOtherService(db.UpsertOtherServiceReq{
					Domain:      item.Domain,
					IP:          item.IP,
					Port:        item.Port,
					ServiceName: item.ServiceName,
					Auth:        item.Auth,
					TaskID:      req.TaskID,
				})
			}

		case "endpoint":
			id, err = req.Store.UpsertEndpoint(db.UpsertEndpointReq{
				URL:    item.URL,
				Method: item.Method,
				Params: item.Params,
				IP:     item.ServiceIP,
				TaskID: req.TaskID,
			})

		default:
			out.Errors[strconv.Itoa(i)] = "unknown type: " + typ
			continue
		}

		if err != nil {
			out.Errors[strconv.Itoa(i)] = err.Error()
			continue
		}
		out.Results = append(out.Results, Result{ID: id, Type: typ})
		if req.TaskID > 0 {
			var sourceNodeID *int64
			if req.OwnerNode > 0 {
				nodeID := req.OwnerNode
				sourceNodeID = &nodeID
			}
			_ = req.Store.SetTaskAssetSource(req.TaskID, id, req.Worker, sourceSummary(req.Worker, req.OwnerNode), sourceNodeID)
		}
		// Lineage anchor: one callback per successfully inserted asset, best-effort.
		if req.Anchor != nil {
			_ = req.Anchor(id)
		}
		// Auto-add to the test scope (source='auto'): only for this item the caller explicitly inserted at the top level, add a
		// conservative scope by its type; assets derived as side effects do not go through here, so the scope does not widen blindly. No-op when TaskID=0.
		// Independent of the coverage switch: task_scope is the task's scope boundary (the filter basis for list/queries), and the
		// coverage switch only decides whether to use it as the denominator for metrics, not whether to accumulate the scope itself.
		if !req.NoAutoScope {
			svcIP := item.ServiceIP
			if svcIP == "" {
				svcIP = item.IP
			}
			_ = req.Store.AddAutoScope(req.TaskID, typ, item.Domain, item.URL, svcIP)
		}
	}

	return out, nil
}
