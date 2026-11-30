package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// identityProbeExpression is the fixed, read-only expression the identity
// audit evaluates in the live page. It observes the effective identity —
// navigator.userAgent, the webdriver flag, navigator.platform and the
// userAgentData client hints that back the sec-ch-ua headers — and touches
// nothing else: no network, no storage, no cookie access, no dialogs. The
// expression evaluates to a plain object so every backend returns the same
// JSON shape (the canary test pins the forbidden surfaces).
const identityProbeExpression = `({
	userAgent: navigator.userAgent,
	webdriver: navigator.webdriver === true,
	platform: navigator.platform || "",
	brands: (navigator.userAgentData && navigator.userAgentData.brands) ? navigator.userAgentData.brands : null,
	hintsPlatform: navigator.userAgentData ? navigator.userAgentData.platform : null,
	hintsMobile: navigator.userAgentData ? navigator.userAgentData.mobile : null
})`

// auditTimeout bounds one identity audit. AuditIdentity takes no context by
// contract, so it runs the probe under its own bounded one.
const auditTimeout = 30 * time.Second

// ConfiguredSessionUA is implemented by every session this package provides
// and by test stubs: it reports the wire user agent the session was
// configured to send. A session that cannot report it cannot prove the wire
// leg of the identity invariant, and the audit says so instead of silently
// skipping the comparison.
type ConfiguredSessionUA interface {
	ConfiguredUA() string
}

// ClientHintBrand is one sec-ch-ua brand entry.
type ClientHintBrand struct {
	Brand   string `json:"brand"`
	Version string `json:"version"`
}

// ClientHints is the userAgentData state the page exposes, which is what
// backs the sec-ch-ua request headers.
type ClientHints struct {
	Brands   []ClientHintBrand `json:"brands,omitempty"`
	Platform string            `json:"platform,omitempty"`
	Mobile   bool              `json:"mobile,omitempty"`
}

// IdentityReport is the audit's evidence. The enforced invariant is internal
// consistency: wire UA, navigator.userAgent, the client hints and the
// platform must all describe the same browser. A mismatch always produces a
// warning and marks the report degraded — never silently — and the caller
// maps that to the lease's degraded status.
type IdentityReport struct {
	// Consistent is true only when the audit produced no warnings.
	Consistent bool `json:"consistent"`
	// Degraded is true whenever the identity is inconsistent or
	// unprovable; it is the honest counterpart of Consistent.
	Degraded bool `json:"degraded"`
	// Warnings explains every inconsistency in plain text.
	Warnings []string `json:"warnings,omitempty"`
	// WireUserAgent is the user agent the session was configured to send;
	// empty when the session pins no wire user agent of its own.
	WireUserAgent string `json:"wire_user_agent,omitempty"`
	// UserAgent is the navigator.userAgent the page observed.
	UserAgent string `json:"user_agent"`
	// Webdriver is the navigator.webdriver flag the page observed.
	Webdriver bool `json:"webdriver"`
	// Platform is the navigator.platform the page observed.
	Platform string `json:"platform,omitempty"`
	// ClientHints is the userAgentData state the page observed, or nil
	// when the identity carries no hints.
	ClientHints *ClientHints `json:"client_hints,omitempty"`
	// ProbedAt is when the probe ran, UTC.
	ProbedAt time.Time `json:"probed_at"`
}

// identityProbeResult is the JSON the fixed probe returns.
type identityProbeResult struct {
	UserAgent     string            `json:"userAgent"`
	Webdriver     bool              `json:"webdriver"`
	Platform      string            `json:"platform"`
	Brands        []ClientHintBrand `json:"brands"`
	HintsPlatform string            `json:"hintsPlatform"`
	HintsMobile   *bool             `json:"hintsMobile"`
}

// chromeMajorRE extracts the Chrome major version from a user agent, which
// is also the version a matching sec-ch-ua brand must carry.
var chromeMajorRE = regexp.MustCompile(`Chrome/([0-9]+)`)

// uaPlatformProfile maps a user agent's platform tokens onto the values a
// consistent browser reports: the userAgentData platform that backs
// sec-ch-ua-platform, the navigator.platform string, and the device class.
// An unrecognized platform yields the zero profile and the platform checks
// are skipped rather than guessed.
type uaPlatformProfile struct {
	Hints     string // userAgentData.platform ("Windows")
	Navigator string // navigator.platform ("Win32")
	Mobile    bool
}

func userAgentPlatformProfile(ua string) uaPlatformProfile {
	switch {
	case strings.Contains(ua, "Windows NT"), strings.Contains(ua, "Win64"):
		return uaPlatformProfile{Hints: "Windows", Navigator: "Win32"}
	case strings.Contains(ua, "iPad"):
		return uaPlatformProfile{Hints: "iOS", Navigator: "iPad", Mobile: true}
	case strings.Contains(ua, "iPhone"):
		return uaPlatformProfile{Hints: "iOS", Navigator: "iPhone", Mobile: true}
	case strings.Contains(ua, "Android"):
		return uaPlatformProfile{Hints: "Android", Navigator: "Linux armv8l", Mobile: true}
	case strings.Contains(ua, "Macintosh"), strings.Contains(ua, "Mac OS X"):
		return uaPlatformProfile{Hints: "macOS", Navigator: "MacIntel"}
	case strings.Contains(ua, "Linux"), strings.Contains(ua, "X11"):
		return uaPlatformProfile{Hints: "Linux", Navigator: "Linux x86_64"}
	}
	return uaPlatformProfile{}
}

// chromeMajor returns the Chrome major version and whether the user agent is
// Chrome-family at all.
func chromeMajor(ua string) (string, bool) {
	match := chromeMajorRE.FindStringSubmatch(ua)
	if match == nil {
		return "", false
	}
	return match[1], true
}

// looksHeadless reports whether the identity advertises a headless build,
// either through the UA string or through the hint brands.
func looksHeadless(ua string, brands []ClientHintBrand) bool {
	if strings.Contains(strings.ToLower(ua), "headless") {
		return true
	}
	for _, brand := range brands {
		if strings.Contains(strings.ToLower(brand.Brand), "headless") {
			return true
		}
	}
	return false
}

// AuditIdentity probes the session's live page with the fixed expression and
// checks the internal identity invariant: the wire user agent,
// navigator.userAgent, the sec-ch-ua client hints and the platform must all
// describe the same browser; navigator.webdriver must be false; no headless
// marker may be present; a Chrome-family user agent must carry matching
// Chrome hints; and a deliberate non-Chrome override must not keep Chromium
// hints. Every violation appends a warning and degrades the report — a
// mismatch is never silently accepted.
func AuditIdentity(s Session) (IdentityReport, error) {
	ctx, cancel := context.WithTimeout(context.Background(), auditTimeout)
	defer cancel()
	raw, err := s.Evaluate(ctx, identityProbeExpression)
	if err != nil {
		return IdentityReport{}, fmt.Errorf("browser identity: probe failed: %w", err)
	}
	var probe identityProbeResult
	if err := json.Unmarshal(raw, &probe); err != nil {
		return IdentityReport{}, fmt.Errorf("browser identity: probe result is not valid JSON: %w", err)
	}

	report := IdentityReport{
		UserAgent: probe.UserAgent,
		Webdriver: probe.Webdriver,
		Platform:  probe.Platform,
		ProbedAt:  time.Now().UTC(),
	}
	warnings := []string{}

	if len(probe.Brands) > 0 || probe.HintsPlatform != "" {
		report.ClientHints = &ClientHints{
			Brands:   probe.Brands,
			Platform: probe.HintsPlatform,
			Mobile:   probe.HintsMobile != nil && *probe.HintsMobile,
		}
	}

	// The wire leg: compare the configured user agent with what the page
	// reports. A session that cannot report its configured agent cannot
	// prove this leg, which is itself a degradation, never a silent skip.
	if provider, ok := s.(ConfiguredSessionUA); ok {
		report.WireUserAgent = provider.ConfiguredUA()
		if report.WireUserAgent != "" && report.WireUserAgent != probe.UserAgent {
			warnings = append(warnings, fmt.Sprintf("wire user agent %q differs from navigator.userAgent %q", report.WireUserAgent, probe.UserAgent))
		}
	} else {
		warnings = append(warnings, "configured wire user agent is unavailable for this session, so the wire leg of the identity invariant was not compared")
	}

	if probe.UserAgent == "" {
		warnings = append(warnings, "navigator.userAgent is empty")
	}
	if probe.Webdriver {
		warnings = append(warnings, "navigator.webdriver is true: automation is detectable")
	}
	if looksHeadless(probe.UserAgent, probe.Brands) {
		warnings = append(warnings, "headless marker present in the effective user agent or client hint brands")
	}

	major, isChrome := chromeMajor(probe.UserAgent)
	if isChrome {
		// A Chrome-family identity must carry client hints, and the
		// Chrome brand version must match the UA's Chrome major.
		if len(probe.Brands) == 0 && probe.HintsPlatform == "" {
			warnings = append(warnings, "chrome-family user agent without client hints: sec-ch-ua hints are expected for a chromium identity")
		} else {
			matchedChromeBrand := false
			for _, brand := range probe.Brands {
				if !strings.Contains(brand.Brand, "Chrome") {
					continue
				}
				matchedChromeBrand = true
				if brand.Version != major {
					warnings = append(warnings, fmt.Sprintf("client hint brand version %q does not match the user agent chrome major version %s", brand.Version, major))
				}
			}
			if !matchedChromeBrand {
				warnings = append(warnings, "chrome-family user agent without a chrome client hint brand")
			}
		}
	} else if len(probe.Brands) > 0 || probe.HintsPlatform != "" {
		// userAgentData only exists on Chromium engines: a deliberate
		// non-Chrome override must not keep Chromium hints.
		warnings = append(warnings, "non-chrome user agent carries client hints: a deliberate non-chromium override must not keep chromium userAgentData")
	}

	// The platform leg: hints platform and navigator.platform must both
	// agree with the platform tokens in the user agent.
	if profile := userAgentPlatformProfile(probe.UserAgent); profile.Hints != "" {
		if probe.HintsPlatform != "" && probe.HintsPlatform != profile.Hints {
			warnings = append(warnings, fmt.Sprintf("client hints platform %q does not match the user agent platform %q", probe.HintsPlatform, profile.Hints))
		}
		if probe.Platform != "" && probe.Platform != profile.Navigator {
			warnings = append(warnings, fmt.Sprintf("navigator.platform %q does not match the user agent platform %q", probe.Platform, profile.Navigator))
		}
		if probe.HintsMobile != nil && *probe.HintsMobile != profile.Mobile {
			if profile.Mobile {
				warnings = append(warnings, "client hints report a desktop device while the user agent describes a mobile one")
			} else {
				warnings = append(warnings, "client hints report a mobile device while the user agent describes a desktop one")
			}
		}
	}

	report.Warnings = warnings
	report.Degraded = len(warnings) > 0
	report.Consistent = len(warnings) == 0
	return report, nil
}
