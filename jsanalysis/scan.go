package jsanalysis

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
)

// Findings and sink citations are the only public evidence a scan emits.
// Secret values never appear in output: each finding carries the kind, the
// source, a file:line citation and a short fingerprint of the value so
// duplicates collapse without exposing what was seen.
const (
	maxSecretFindings = 500
	maxSinks          = 500
)

type secretPattern struct {
	kind string
	re   *regexp.Regexp
}

// Specific patterns run first; the generic assignment pattern runs last and
// is skipped wherever its value overlaps a value already attributed, so one
// token is never reported under two kinds.
var secretPatterns = []secretPattern{
	{"aws_access_key_id", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"github_token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,255}\b`)},
	{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{"slack_token", regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,250}\b`)},
	{"sendgrid_key", regexp.MustCompile(`\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}\b`)},
	{"stripe_secret_key", regexp.MustCompile(`\b[sr]k_live_[0-9a-zA-Z]{16,}\b`)},
	{"jwt", regexp.MustCompile(`\beyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}\b`)},
	{"private_key", regexp.MustCompile(`-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----`)},
	{"assigned_secret", regexp.MustCompile(`(?i)\b(?:api[_-]?key|apikey|secret|token|password|passwd)\b\s*[:=]\s*["']([^"'\s]{16,256})["']`)},
}

type sinkPattern struct {
	kind string
	re   *regexp.Regexp
}

var sinkPatterns = []sinkPattern{
	{"eval", regexp.MustCompile(`\beval\s*\(`)},
	{"new Function", regexp.MustCompile(`\bnew\s+Function\s*\(`)},
	{"setTimeout-string", regexp.MustCompile("\\bsetTimeout\\s*\\(\\s*[\"'`]")},
	{"setInterval-string", regexp.MustCompile("\\bsetInterval\\s*\\(\\s*[\"'`]")},
	{"innerHTML", regexp.MustCompile(`\.innerHTML\s*=`)},
	{"insertAdjacentHTML", regexp.MustCompile(`\.insertAdjacentHTML\s*\(`)},
	{"document.write", regexp.MustCompile(`\bdocument\.write(?:ln)?\s*\(`)},
	{"dangerouslySetInnerHTML", regexp.MustCompile(`\bdangerouslySetInnerHTML\s*[:=]`)},
	{"postMessage-wildcard", regexp.MustCompile(`\bpostMessage\s*\([^)]{0,200}?["']\*["']\s*[,)]`)},
}

type scanOutput struct {
	secrets  []map[string]any
	sinks    []map[string]any
	warnings []string
	degraded bool
}

func scanSecretsAndSinks(body []byte, sourceFile string) scanOutput {
	var out scanOutput
	var covered [][2]int
	overlaps := func(start, end int) bool {
		for _, span := range covered {
			if start < span[1] && end > span[0] {
				return true
			}
		}
		return false
	}
	seenSecrets := map[string]bool{}
	secretCapped := false
	for _, pattern := range secretPatterns {
		for _, location := range pattern.re.FindAllSubmatchIndex(body, -1) {
			valueStart, valueEnd := location[0], location[1]
			if len(location) >= 4 && location[2] >= 0 {
				valueStart, valueEnd = location[2], location[3]
			}
			if overlaps(valueStart, valueEnd) {
				continue
			}
			value := string(body[valueStart:valueEnd])
			fingerprint := secretFingerprint(pattern.kind, value)
			if seenSecrets[fingerprint] {
				continue
			}
			covered = append(covered, [2]int{valueStart, valueEnd})
			seenSecrets[fingerprint] = true
			if len(out.secrets) >= maxSecretFindings {
				if !secretCapped {
					secretCapped = true
					out.warnings = append(out.warnings, "Secret findings were capped at the analysis limit, so later matches were not recorded.")
					out.degraded = true
				}
				continue
			}
			out.secrets = append(out.secrets, map[string]any{
				"kind":        pattern.kind,
				"source":      sourceFile,
				"file":        sourceFile,
				"line":        lineForOffset(body, valueStart),
				"fingerprint": fingerprint,
				"length":      valueEnd - valueStart,
			})
		}
	}
	seenSinks := map[string]bool{}
	sinkCapped := false
	for _, pattern := range sinkPatterns {
		for _, location := range pattern.re.FindAllSubmatchIndex(body, -1) {
			snippet := string(body[location[0]:location[1]])
			fingerprint := secretFingerprint(pattern.kind, snippet)
			if seenSinks[fingerprint] {
				continue
			}
			seenSinks[fingerprint] = true
			if len(out.sinks) >= maxSinks {
				if !sinkCapped {
					sinkCapped = true
					out.warnings = append(out.warnings, "Sink citations were capped at the analysis limit, so later matches were not recorded.")
					out.degraded = true
				}
				continue
			}
			out.sinks = append(out.sinks, map[string]any{
				"kind":        pattern.kind,
				"file":        sourceFile,
				"line":        lineForOffset(body, location[0]),
				"fingerprint": fingerprint,
			})
		}
	}
	return out
}

// lineForOffset returns the 1-based line holding the given byte offset.
func lineForOffset(body []byte, offset int) int {
	line := 1
	for i := 0; i < offset && i < len(body); i++ {
		if body[i] == '\n' {
			line++
		}
	}
	return line
}

// secretFingerprint digests the kind together with the value so identical
// values collapse and different kinds stay distinct, all without ever
// exposing the value itself.
func secretFingerprint(kind, value string) string {
	sum := sha256.Sum256([]byte(kind + ":" + value))
	return hex.EncodeToString(sum[:])[:16]
}
