package report

import (
	"regexp"
	"strings"
)

// GateResult is the report gate's verdict. Errors block a delivery report;
// Warnings are facts the operator should see before submitting.
type GateResult struct {
	Errors   []string
	Warnings []string
}

// OK reports whether the report is deliverable.
func (r GateResult) OK() bool { return len(r.Errors) == 0 }

var (
	findingHeadingRe = regexp.MustCompile(`^### (\d+)\. \[([A-Z]+)\] (.+)$`)
	validSeverities  = map[string]bool{"CRITICAL": true, "HIGH": true, "MEDIUM": true, "LOW": true, "INFO": true}
)

// Gate validates a rendered report before it can be called a deliverable. It is
// a textual gate over the document the renderer produced: structure, severity
// vocabulary, and whether every finding carries replayable proof or admits that
// it does not.
func Gate(markdown string) GateResult {
	var res GateResult
	lines := strings.Split(strings.ReplaceAll(markdown, "\r\n", "\n"), "\n")

	if !strings.HasPrefix(strings.TrimSpace(markdown), "# ") {
		res.Errors = append(res.Errors, "missing report title")
	}
	if indexOfSection(lines, "## Summary") < 0 {
		res.Errors = append(res.Errors, "missing Summary section")
	} else if !sectionHasBullet(lines, "## Summary", "## Findings") {
		res.Errors = append(res.Errors, "Summary section has no summary lines")
	}
	findingsStart := indexOfSection(lines, "## Findings")
	if findingsStart < 0 {
		res.Errors = append(res.Errors, "missing Findings section")
		return res
	}

	type findingBlock struct {
		body []string
	}
	var blocks []findingBlock
	noFindings := false
	for i := findingsStart + 1; i < len(lines); i++ {
		line := lines[i]
		if strings.HasPrefix(line, "## ") {
			break
		}
		if m := findingHeadingRe.FindStringSubmatch(line); m != nil {
			blocks = append(blocks, findingBlock{})
			if !validSeverities[m[2]] {
				res.Errors = append(res.Errors, "finding "+itoa(len(blocks))+": unknown severity ["+m[2]+"]")
			}
			if got := decimal(m[1]); got != len(blocks) {
				res.Errors = append(res.Errors, "finding heading numbering broken at: "+line)
			}
			continue
		}
		if strings.HasPrefix(line, "### ") {
			res.Errors = append(res.Errors, "malformed finding heading: "+line)
			continue
		}
		if strings.Contains(line, "_No vulnerabilities were confirmed") {
			noFindings = true
		}
		if len(blocks) > 0 {
			blocks[len(blocks)-1].body = append(blocks[len(blocks)-1].body, line)
		}
	}
	if len(blocks) == 0 {
		if !noFindings {
			res.Errors = append(res.Errors, "Findings section is empty")
		}
		return res
	}

	for i, b := range blocks {
		num := itoa(i + 1)
		if !blockHasProse(b.body) {
			res.Errors = append(res.Errors, "finding "+num+": no summary text")
		}
		// Impact and remediation are what a triager reads first. Their absence is not a
		// structural error (older findings predate the sections), but a deliverable that
		// ships without them is a warning the operator should see before submitting.
		if !containsFold(b.body, "**Impact:**") {
			res.Warnings = append(res.Warnings, "finding "+num+": no impact section, a triager will ask for it")
		}
		if !containsFold(b.body, "**Remediation:**") {
			res.Warnings = append(res.Warnings, "finding "+num+": no remediation section")
		}
		reqs, resps, malformed := splitPacketFences(b.body)
		for _, m := range malformed {
			res.Errors = append(res.Errors, "finding "+num+": "+m)
		}
		if len(reqs) == 0 && len(resps) == 0 {
			if !containsFold(b.body, "model-authored") {
				res.Errors = append(res.Errors, "finding "+num+": no replayable packet and no model-authored disclosure")
				continue
			}
			res.Warnings = append(res.Warnings, "finding "+num+": proof is model-authored, not captured traffic")
			continue
		}
		for _, req := range reqs {
			if !requestHasHost(req) {
				res.Errors = append(res.Errors, "finding "+num+": captured request has no Host header and no absolute target")
			}
		}
		if len(reqs) == 0 {
			res.Warnings = append(res.Warnings, "finding "+num+": captured response without a captured request")
		}
	}
	return res
}

// splitPacketFences collects the http fences of one finding, classifying each by
// its first line and reporting blocks that cannot be a packet.
func splitPacketFences(body []string) (reqs, resps [][]string, malformed []string) {
	inFence, isHTTP := false, false
	var cur []string
	flush := func() {
		defer func() { cur = nil }()
		if !isHTTP {
			return
		}
		if len(cur) == 0 {
			malformed = append(malformed, "empty HTTP packet block")
			return
		}
		first := strings.TrimSpace(cur[0])
		switch {
		case requestLineRe.MatchString(first):
			reqs = append(reqs, cur)
		case statusLineRe.MatchString(first):
			resps = append(resps, cur)
		default:
			malformed = append(malformed, "packet does not start with a request or status line: "+first)
		}
	}
	for _, line := range body {
		trimmed := strings.TrimSpace(line)
		if !inFence {
			if trimmed == "```http" || trimmed == "~~~~http" {
				inFence, isHTTP, cur = true, true, nil
			} else if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~~") {
				inFence, isHTTP, cur = true, false, nil
			}
			continue
		}
		if trimmed == "```" || trimmed == "~~~~" {
			flush()
			inFence, isHTTP = false, false
			continue
		}
		cur = append(cur, line)
	}
	if inFence {
		malformed = append(malformed, "unclosed packet block")
	}
	return
}

func requestHasHost(packet []string) bool {
	for _, line := range packet {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "host:") {
			return true
		}
	}
	parts := strings.Fields(strings.TrimSpace(packet[0]))
	return len(parts) >= 2 && strings.HasPrefix(parts[1], "http")
}

func blockHasProse(body []string) bool {
	inFence := false
	for _, line := range body {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~~") {
			inFence = !inFence
			continue
		}
		if inFence || trimmed == "" || strings.HasPrefix(trimmed, "**") || strings.HasPrefix(trimmed, "_") {
			continue
		}
		return true
	}
	return false
}

func indexOfSection(lines []string, name string) int {
	for i, line := range lines {
		if strings.TrimSpace(line) == name {
			return i
		}
	}
	return -1
}

func sectionHasBullet(lines []string, start, end string) bool {
	from, to := indexOfSection(lines, start), indexOfSection(lines, end)
	if from < 0 || to < from {
		return false
	}
	for _, line := range lines[from:to] {
		if strings.HasPrefix(strings.TrimSpace(line), "- ") {
			return true
		}
	}
	return false
}

func containsFold(body []string, needle string) bool {
	for _, line := range body {
		if strings.Contains(strings.ToLower(line), strings.ToLower(needle)) {
			return true
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

func decimal(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int(c-'0')
	}
	return n
}
