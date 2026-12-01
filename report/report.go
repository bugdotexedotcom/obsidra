// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"obsidra/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
	// Evidence returns the traffic bound to a finding, in recorded order. A nil
	// func renders the finding's model-authored prose only, which is what reports
	// produced before evidence binding existed look like.
	Evidence func(*db.Node) []CapturedExchange
	// StandaloneReport returns the detailed triage report (findings.report) written
	// by update_finding_report for a finding node, when available.
	StandaloneReport func(*db.Node) string
}

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
	// Deliverable sections captured when the finding was filed. A reviewer reading the
	// report should not have to reconstruct impact and remediation from the summary.
	Description string
	Impact      string
	Remediation string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass   string `json:"vulnclass"`
		Name        string `json:"name"`
		Severity    string `json:"severity"`
		Summary     string `json:"summary"`
		Description string `json:"description"`
		Impact      string `json:"impact"`
		Remediation string `json:"remediation"`
		Evidence    struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{
		VulnClass: p.VulnClass, Name: p.Name, Severity: p.Severity, Summary: p.Summary,
		PoC: p.Evidence.PoC, Description: p.Description, Impact: p.Impact, Remediation: p.Remediation,
	}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Penetration Test Report - %s\n\n", nz(in.Title, "Untitled Engagement"))
	fmt.Fprintf(&b, "- **Engagement Goal:** %s\n", nz(in.Goal, "(not specified)"))
	fmt.Fprintf(&b, "- **Generated:** %s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "- Confirmed findings: **%d**\n", len(in.Findings))
	fmt.Fprintf(&b, "- Assets: ")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## Findings\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_No vulnerabilities were confirmed in this engagement._\n\n")
	} else {
		type renderedFinding struct {
			node *db.Node
			view findingView
		}
		fs := make([]renderedFinding, 0, len(in.Findings))
		for _, n := range in.Findings {
			fs = append(fs, renderedFinding{node: n, view: parseFinding(n)})
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].view.Severity] < sevRank[fs[j].view.Severity] })
		for i, rf := range fs {
			f := rf.view
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "Unclassified")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if f.Description != "" {
				fmt.Fprintf(&b, "**Description:**\n\n%s\n\n", f.Description)
			}
			if f.Impact != "" {
				fmt.Fprintf(&b, "**Impact:**\n\n%s\n\n", f.Impact)
			}
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / Evidence:**\n\n```\n%s\n```\n\n", f.PoC)
			}
			if f.Remediation != "" {
				fmt.Fprintf(&b, "**Remediation:**\n\n%s\n\n", f.Remediation)
			}
			if in.StandaloneReport != nil {
				if sr := sanitizeEmbeddedReportHeadings(strings.TrimSpace(in.StandaloneReport(rf.node))); sr != "" && sr != "# report" {
					fmt.Fprintf(&b, "**Triage Report:**\n\n%s\n\n", sr)
				}
			}
			// Every finding either carries captured traffic or says it does not. The
			// gate turns that disclosure into a warning rather than silently passing
			// model prose off as replayable proof.
			var exchanges []CapturedExchange
			if in.Evidence != nil {
				exchanges = in.Evidence(rf.node)
			}
			if len(exchanges) == 0 {
				b.WriteString("_No captured traffic is bound to this finding; the PoC above is model-authored and has not been replayable from traffic._\n\n")
				continue
			}
			renderCapturedTraffic(&b, exchanges)
		}
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

// sanitizeEmbeddedReportHeadings demotes ATX headings (#, ##, ###) inside an
// embedded standalone finding report to bold section labels so they cannot
// collide with Gate's top-level "## Findings" / "### N. [SEV] Title" parser.
func sanitizeEmbeddedReportHeadings(md string) string {
	if md == "" || md == "# report" {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			title := strings.TrimSpace(strings.TrimLeft(trimmed, "#"))
			if title != "" {
				lines[i] = "**" + title + "**"
			}
		}
	}
	return strings.Join(lines, "\n")
}
