package programs

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// bugcrowdHistoryVersions bounds how many published brief versions are read to date
// scope additions. Bugcrowd keeps ~20; the window the hunt board ranks by is at most
// 30 days, so older versions cannot date anything the board would count, and each
// version costs one request against the platform's budget.
const bugcrowdHistoryVersions = 3

// bugcrowdHistoryBudget bounds how many programs get a history walk per client (one
// client is created per poll round). Each walk costs up to bugcrowdHistoryVersions
// requests, so without a budget a scope batch of 120 programs would fire hundreds of
// requests at the site and trip its rate limiting.
const bugcrowdHistoryBudget = 40

// DateScopeFromHistory fills ScopeItem.CreatedAt for a Bugcrowd scope by walking the
// brief's published versions newest-first.
//
// Bugcrowd publishes no per-asset date: a scope item is an entry in a version document,
// so its age has to be derived. An asset that is present in version i and absent from
// version i+1 (the next older one) first appeared in version i, and that version's
// publishedAt is its date. Assets that already exist in the oldest version we read stay
// undated here — the caller falls back to the launch date, which is honest for
// something we cannot date inside the ranking window.
//
// The walk stops as soon as every asset is dated, or when a version older than window
// is reached: nothing older can be "fresh", and the requests are not free.
func (c *BugcrowdClient) DateScopeFromHistory(ctx context.Context, handle string, items []ScopeItem, window time.Duration, now time.Time) ([]ScopeItem, error) {
	if strings.TrimSpace(c.APIToken) != "" {
		// The Hacker API exposes the current scope only, not per-version scope
		// documents, so it cannot date individual assets. Existing rows keep
		// their dates; newly observed assets are dated by the poll itself.
		return items, nil
	}
	var cl bugcrowdChangelog
	if err := c.getJSON(ctx, "/engagements/"+url.PathEscape(handle)+"/changelog.json", &cl); err != nil {
		return items, err
	}
	return c.dateFromVersions(ctx, handle, cl, items, window, now)
}

// dateFromVersions is the walk itself, with the changelog already in hand so a caller
// that just fetched it does not pay for a second request.
func (c *BugcrowdClient) dateFromVersions(ctx context.Context, handle string, cl bugcrowdChangelog, items []ScopeItem, window time.Duration, now time.Time) ([]ScopeItem, error) {
	if len(items) == 0 || !c.authenticated() {
		return items, nil
	}
	type version struct {
		path string
		at   time.Time
	}
	versions := make([]version, 0, len(cl.Changelogs))
	for _, ch := range cl.Changelogs {
		if !validBugcrowdDocPath(handle, ch.ShowURL) {
			continue
		}
		at, perr := time.Parse(time.RFC3339, ch.PublishedAt)
		if perr != nil {
			continue
		}
		versions = append(versions, version{path: ch.ShowURL, at: at})
	}
	if len(versions) == 0 {
		return items, nil
	}
	// Start with the current document's assets, then walk older versions: the first
	// version WITHOUT an asset tells us the version that introduced it.
	index := map[string]int{}
	for i, it := range items {
		index[scopeKey(it)] = i
	}
	dated := make([]bool, len(items))
	cutoff := now.Add(-window)
	// A program whose newest brief version predates the window cannot have gained scope
	// inside it, so every asset it has is at most that old. This bound needs no extra
	// request (the changelog is already in hand), so it is applied to every program
	// regardless of the walk budget; that is what turns "cannot tell" into "definitely not
	// new" for the whole corpus after a single round.
	if versions[0].at.Before(cutoff) {
		for i := range items {
			if items[i].CreatedAt.IsZero() {
				items[i].CreatedAt = versions[0].at
				items[i].DateBound = true
			}
		}
		return items, nil
	}
	// The program changed inside the window, so dating its assets needs the older versions
	// (one request each). That is what the per-round budget bounds.
	if c.historySpent >= bugcrowdHistoryBudget {
		return items, nil
	}
	c.historySpent++

	// The current version is versions[0]; an asset is introduced by the newest version
	// that still contains it. "newer" holds the asset set of the version just read.
	newer := make(map[string]struct{}, len(index))
	for key := range index {
		newer[key] = struct{}{}
	}
	for i := 1; i < len(versions) && i < bugcrowdHistoryVersions+1; i++ {
		v := versions[i]
		if v.at.Before(cutoff) {
			// This version predates the window: everything still undated is older than
			// the window, so the launch fallback is accurate enough and we stop.
			break
		}
		doc, err := c.fetchDocument(ctx, v.path)
		if err != nil {
			if errors.Is(err, ErrBugcrowdSessionExpired) || errors.Is(err, ErrBugcrowdBlocked) {
				return items, err
			}
			break // one unreadable version must not fail the whole read
		}
		older := map[string]struct{}{}
		for _, it := range doc.scopeItems() {
			older[scopeKey(it)] = struct{}{}
		}
		// Assets in "newer" that are absent here were introduced by the version that
		// produced "newer" — dated with that version's publishedAt.
		introduced := versions[i-1].at
		for key := range newer {
			if _, still := older[key]; still {
				continue
			}
			if idx, ok := index[key]; ok && !dated[idx] {
				items[idx].CreatedAt = introduced
				items[idx].DateFromHistory = true
				dated[idx] = true
			}
		}
		newer = older
	}
	return items, nil
}

// scopeKey identifies one asset across versions.
func scopeKey(it ScopeItem) string {
	return fmt.Sprintf("%s|%s", it.AssetType, it.Identifier)
}

// NewestVersionDate returns when the platform last published a version of this program's
// brief. It costs one request, so a caller can decide whether a full scope read is worth it.
func (c *BugcrowdClient) NewestVersionDate(ctx context.Context, handle string) (time.Time, error) {
	if strings.TrimSpace(c.APIToken) != "" {
		return c.apiNewestVersionDate(ctx, handle)
	}
	var cl bugcrowdChangelog
	if err := c.getJSON(ctx, "/engagements/"+url.PathEscape(handle)+"/changelog.json", &cl); err != nil {
		return time.Time{}, err
	}
	if len(cl.Changelogs) == 0 {
		return time.Time{}, errors.New("empty changelog")
	}
	at, err := time.Parse(time.RFC3339, cl.Changelogs[0].PublishedAt)
	if err != nil {
		return time.Time{}, fmt.Errorf("publishedAt %q: %w", cl.Changelogs[0].PublishedAt, err)
	}
	return at, nil
}
