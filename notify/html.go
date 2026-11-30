package notify

import (
	"fmt"
	"strings"
)

// This file renders the email HTML body. It deliberately uses inline styles and simple
// table layout instead of modern CSS: email clients (Outlook and Chinese corporate
// mailboxes in particular) differ wildly in their support for <style> blocks and
// flex/grid, and inline styles are the only form that renders correctly everywhere.

// htmlSeverityColor returns the accent colour for a severity, used for the left bar and
// the title.
func htmlSeverityColor(severity string) string {
	switch severity {
	case "critical":
		return "#d32029"
	case "high":
		return "#e8830c"
	case "medium":
		return "#d4b106"
	case "low":
		return "#1677ff"
	default:
		return "#8c8c8c"
	}
}

// htmlTitle returns the email subject.
func htmlTitle(m Message) string {
	return markdownTitle(m)
}

// htmlBody renders the email body HTML. maxRunes<=0 means no truncation.
func htmlBody(m Message, maxRunes int) string {
	var b strings.Builder
	b.WriteString(`<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;font-size:14px;color:#262626;line-height:1.6;">`)
	if m.Batch {
		b.WriteString(htmlBatchIntro(m))
		for _, it := range m.Items {
			b.WriteString(htmlItem(it, false))
		}
	} else if len(m.Items) > 0 {
		b.WriteString(htmlItem(m.Items[0], true))
	}
	if m.HomeURL != "" {
		fmt.Fprintf(&b, `<p style="margin:16px 0 0;"><a href="%s" style="color:#1677ff;">View all in the platform</a></p>`, htmlEscapeAttr(m.HomeURL))
	}
	b.WriteString(`</div>`)
	return TruncateHTML(b.String(), maxRunes)
}

// htmlBatchIntro renders the start of a digest email: item count and severity
// distribution.
func htmlBatchIntro(m Message) string {
	var b strings.Builder
	noun, _ := digestNoun(m.Items)
	if m.WindowMinutes > 0 {
		fmt.Fprintf(&b, `<h2 style="font-size:16px;margin:0 0 4px;">%d new %s in the last %d minutes</h2>`, len(m.Items), noun, m.WindowMinutes)
	} else {
		fmt.Fprintf(&b, `<h2 style="font-size:16px;margin:0 0 4px;">%d new %s</h2>`, len(m.Items), noun)
	}
	counts := map[string]int{}
	for _, it := range m.Items {
		counts[it.Severity]++
	}
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf(`<span style="color:%s;font-weight:600;">%s %d</span>`,
				htmlSeverityColor(sev), htmlEscape(SeverityLabel(sev)), n))
		}
	}
	if len(parts) > 0 {
		fmt.Fprintf(&b, `<p style="margin:0 0 12px;">%s</p>`, strings.Join(parts, " &middot; "))
	}
	return b.String()
}

// htmlItem renders a single finding. full=true includes the summary and back-link (a
// single push); false squeezes it into one line (digest list).
func htmlItem(it Item, full bool) string {
	color := htmlSeverityColor(it.Severity)
	var b strings.Builder
	if full {
		fmt.Fprintf(&b, `<div style="border-left:4px solid %s;padding:8px 0 8px 12px;margin-bottom:12px;">`, color)
	} else {
		fmt.Fprintf(&b, `<div style="border-left:3px solid %s;padding:4px 0 4px 10px;margin-bottom:8px;">`, color)
	}
	// The label is escaped too: for a severity outside the four known ones SeverityLabel
	// echoes the stored value back.
	headline := htmlEscape(it.Title())
	if label := SeverityLabel(it.Severity); label != "" {
		headline = htmlEscape(label) + " &middot; " + headline
	}
	b.WriteString(`<div style="font-weight:600;">` + headline + `</div>`)

	if it.IsProgram() {
		// A digest row is the headline alone, see writeProgramItem.
		if full {
			writeHTMLProgramBody(&b, it)
		}
		b.WriteString(`</div>`)
		return b.String()
	}

	if !full {
		var extras []string
		if a := assetLine(it.Assets, maxAssetsShown); a != "" {
			extras = append(extras, htmlEscape(a))
		}
		if it.Summary != "" {
			extras = append(extras, htmlEscape(OneLine(it.Summary, 60)))
		}
		if len(extras) > 0 {
			fmt.Fprintf(&b, `<div style="color:#595959;font-size:13px;">%s</div>`, strings.Join(extras, " &middot; "))
		}
		b.WriteString(`</div>`)
		return b.String()
	}

	if it.IsStatusChange() {
		fmt.Fprintf(&b, `<div><b>Status change</b>: %s -> %s</div>`,
			htmlEscape(StatusLabel(it.FromStatus)), htmlEscape(StatusLabel(it.ToStatus)))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		fmt.Fprintf(&b, `<div><b>Type</b>: %s</div>`, htmlEscape(it.VulnClass))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		fmt.Fprintf(&b, `<div><b>Assets</b>: %s</div>`, htmlEscape(a))
	}
	if s := OneLine(it.Summary, maxSummaryRunes); s != "" {
		fmt.Fprintf(&b, `<div><b>Summary</b>: %s</div>`, htmlEscape(s))
	}
	if it.DetailURL != "" {
		fmt.Fprintf(&b, `<div style="margin-top:6px;"><a href="%s" style="color:#1677ff;">View details</a></div>`, htmlEscapeAttr(it.DetailURL))
	}
	b.WriteString(`</div>`)
	return b.String()
}

// writeHTMLProgramBody writes the body of a single program alert: one div per line of the
// list, then the links.
func writeHTMLProgramBody(b *strings.Builder, it Item) {
	for _, line := range programBody(it) {
		fmt.Fprintf(b, `<div>%s</div>`, htmlEscape(line))
	}
	if it.DetailURL != "" {
		fmt.Fprintf(b, `<div style="margin-top:6px;"><a href="%s" style="color:#1677ff;">View details</a></div>`, htmlEscapeAttr(it.DetailURL))
	}
	if label, link := programPageLink(it); link != "" {
		fmt.Fprintf(b, `<div style="margin-top:6px;"><a href="%s" style="color:#1677ff;">%s</a></div>`, htmlEscapeAttr(link), htmlEscape(label))
	}
}

// htmlEscape escapes HTML text content. Finding titles and summaries come from the
// target under test and from model output, so they are untrusted -- without escaping
// this would allow injecting arbitrary HTML (including remote images) into the email.
func htmlEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}

// htmlEscapeAttr escapes an HTML attribute value (quoting on top of the text escaping,
// so a quote inside the URL cannot close the href attribute early).
func htmlEscapeAttr(s string) string {
	s = htmlEscape(s)
	s = strings.ReplaceAll(s, "\"", "&quot;")
	return s
}
