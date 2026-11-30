package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"obsidra/programs"
)

// HackenProof serves each public program page as a Nuxt SSR document. Its
// payload carries fields the MCP tool cannot report: whether submissions are
// still open (activityStatus) and when the program ended. Reading the page
// therefore supplies both the scope and the submission state in one request.

const hackenProofPageURL = "https://hackenproof.com/programs/%s"

// hackenProofPageProgram is the program node of a public program page.
type hackenProofPageProgram struct {
	Title        string
	ProgramRules string
	// Status is the program-level state (LIVE, PAUSED). Activity is the
	// per-program activity (Active, Completed) and is null for some programs, so
	// both are read and combined rather than trusting either one alone.
	Status      string
	Activity    string
	CompanyName string
	CompanySlug string
	EndDate     string
	StartDate   string
	Rewards     *hackenProofRewards
	Scopes      []hackenProofPageScope
}

// hackenProofDateLayout is how HackenProof writes dates ("21 Apr 2023").
const hackenProofDateLayout = "02 Jan 2006"

// hackenProofParseDate parses an optional HackenProof date.
func hackenProofParseDate(raw string) *time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parsed, err := time.Parse(hackenProofDateLayout, raw)
	if err != nil {
		return nil
	}
	return &parsed
}

type hackenProofPageScope struct {
	Criticality       string
	Target            string
	TargetDescription string
	Title             string
}

var (
	hackenProofPagePayloadRe = regexp.MustCompile(`(?s)<script[^>]*id="__NUXT_DATA__"[^>]*>(.*?)</script>`)
	hackenProofBareHostRe    = regexp.MustCompile(`^[a-z0-9.[\]:-]+$`)
)

// errHackenProofPageUnusable reports that a page did not yield a program node, so
// the caller can fall back to the MCP tool instead of treating it as "no data".
var errHackenProofPageUnusable = errors.New("hackenproof: program page payload not usable")

// parseHackenProofPage extracts the program node from a program page.
func parseHackenProofPage(html []byte) (*hackenProofPageProgram, error) {
	match := hackenProofPagePayloadRe.FindSubmatch(html)
	if len(match) < 2 {
		return nil, fmt.Errorf("%w: no payload script", errHackenProofPageUnusable)
	}
	payload, err := decodeNuxtPayload(match[1])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errHackenProofPageUnusable, err)
	}
	node, ok := findNuxtProgramNode(payload)
	if !ok {
		return nil, fmt.Errorf("%w: no program node", errHackenProofPageUnusable)
	}
	page := &hackenProofPageProgram{
		Title:        nuxtString(payload, node["title"]),
		ProgramRules: nuxtString(payload, node["programRules"]),
		CompanyName:  nuxtString(payload, node["companyName"]),
		CompanySlug:  nuxtString(payload, node["companySlug"]),
		EndDate:      nuxtString(payload, node["endDate"]),
		StartDate:    nuxtString(payload, node["startDate"]),
		Status:       nuxtString(payload, node["status"]),
		Activity:     nuxtString(payload, nuxtKey(payload, node["activityStatus"], "name")),
	}
	if rewards := nuxtMap(payload, node["rewards"]); rewards != nil {
		page.Rewards = &hackenProofRewards{
			CriticalMin: nuxtFloat(payload, rewards["critical_min"]),
			CriticalMax: nuxtFloat(payload, rewards["critical_max"]),
			HighMin:     nuxtFloat(payload, rewards["high_min"]),
			HighMax:     nuxtFloat(payload, rewards["high_max"]),
			MediumMin:   nuxtFloat(payload, rewards["medium_min"]),
			MediumMax:   nuxtFloat(payload, rewards["medium_max"]),
			LowMin:      nuxtFloat(payload, rewards["low_min"]),
			LowMax:      nuxtFloat(payload, rewards["low_max"]),
		}
	}
	if raw := nuxtList(payload, node["scopes"]); raw != nil {
		for _, entry := range raw {
			scope := nuxtMap(payload, entry)
			if scope == nil || nuxtBool(payload, scope["out_of_scope"]) {
				continue
			}
			target := strings.TrimSpace(nuxtString(payload, scope["target"]))
			if target == "" {
				continue
			}
			page.Scopes = append(page.Scopes, hackenProofPageScope{
				Criticality:       nuxtString(payload, scope["criticality"]),
				Target:            target,
				TargetDescription: nuxtString(payload, scope["target_description"]),
				Title:             nuxtString(payload, scope["title"]),
			})
		}
	}
	return page, nil
}

// fetchPagePayload GETs one public program page and parses it.
func (h *hackenProofSource) fetchPagePayload(ctx context.Context, handle string) (*hackenProofPageProgram, error) {
	url := fmt.Sprintf(hackenProofPageURL, handle)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", hackenProofUserAgent)
	req.Header.Set("Accept", "text/html")
	resp, err := h.httpClient().Do(req)
	if err != nil {
		// Docker's embedded DNS intermittently answers NXDOMAIN for a moment; one
		// retry keeps a transient blip from skipping this program for a whole day.
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if retryReq, rerr := http.NewRequestWithContext(ctx, http.MethodGet, url, nil); rerr == nil {
			retryReq.Header.Set("User-Agent", hackenProofUserAgent)
			retryReq.Header.Set("Accept", "text/html")
			resp, err = h.httpClient().Do(retryReq)
		}
		if err != nil {
			return nil, err
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("hackenproof: program page http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	return parseHackenProofPage(body)
}

// hackenProofSubmissionState maps the page's own signals onto the submission
// state the rest of the console understands. A paused program is paused; a
// completed one is closed even though its program status stays LIVE; an expired
// end date closes it too. An empty result means the page did not say, and the UI
// keeps showing "unknown" instead of inventing a state.
func hackenProofSubmissionState(status, activity string, endDate *time.Time) string {
	status = strings.ToLower(strings.TrimSpace(status))
	activity = strings.ToLower(strings.TrimSpace(activity))
	switch {
	case status == "paused":
		return "paused"
	case activity == "completed":
		return "closed"
	case activity == "active":
		return "open"
	case status == "live":
		if endDate != nil && endDate.Before(time.Now()) {
			return "closed"
		}
		return "open"
	case status != "":
		return "closed"
	default:
		return ""
	}
}

// hackenProofSnapshot builds the listing snapshot for one handle.
func hackenProofSnapshot(handle string) programs.Snapshot {
	return programs.Snapshot{
		Platform:   programs.PlatformHackenProof,
		Handle:     handle,
		ExternalID: handle,
		Name:       handle,
		OpenScope:  true,
	}
}

// scopeItemsFromPage maps the page scopes onto the shared scope model.
func scopeItemsFromPage(scopes []hackenProofPageScope) []programs.ScopeItem {
	out := make([]programs.ScopeItem, 0, len(scopes))
	for _, scope := range scopes {
		out = append(out, programs.ScopeItem{
			AssetType:             firstNonEmpty(scope.Title, "other"),
			Identifier:            scope.Target,
			EligibleForBounty:     true,
			EligibleForSubmission: true,
			MaxSeverity:           strings.ToLower(strings.TrimSpace(scope.Criticality)),
			Instruction:           strings.TrimSpace(scope.TargetDescription),
		})
	}
	return out
}
