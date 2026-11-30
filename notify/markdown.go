package notify

import (
	"fmt"
	"strings"
)

// This file holds the message rendering shared by the "Markdown family" channels
// (DingTalk, WeCom). Feishu uses card JSON, Telegram uses HTML and email uses HTML, so
// each of those renders in its own adapter.

// maxAssetsShown is the maximum number of assets listed in a message. A finding can be
// anchored to dozens of assets; listing them all bloats the message without adding
// information -- nobody reads the fourth domain onwards in an IM.
const maxAssetsShown = 3

// maxSummaryRunes is how far a summary is squeezed. An IM message is a "go look at the
// details" hint, not the report itself; the full content lives in the platform.
const maxSummaryRunes = 120

// markdownReservedBytes is set aside for the message header (digest line + severity
// distribution + a possible truncation note) and footer (platform link). Item-wise
// packing subtracts it from the budget so the header and footer are never cut -- once
// they are, the reader cannot even tell which batch this is or how many items are
// missing.
const markdownReservedBytes = 320

// markdownEscape escapes markdown metacharacters.
//
// Why it is mandatory: finding titles, summaries, classes and asset display names all
// come from **untrusted sources** -- titles and summaries from model output (the model
// reads the target's responses), asset urls from scan results (full URLs, including a
// target-controlled query string). Without escaping, a finding titled
//
//	Login form SQL injection\n[Urgent: verify your account here](http://attacker.tld)
//
// would render in the security engineer's DingTalk/Feishu as a **clickable external
// link**; and `![](http://attacker.tld/beacon)` would be fetched by the client at render
// time, announcing that the finding has been read and leaking the reader's IP. Even
// with benign content, injected bold or block quotes can push the critical finding below
// the fold.
//
// The escape set covers title/link/emphasis/list/quote/strikethrough -- the characters
// that change structure or create clickable elements. `\` must be handled first,
// otherwise it re-escapes the backslashes added afterwards.
func markdownEscape(s string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		"`", "\\`",
		"*", `\*`,
		"_", `\_`,
		"[", `\[`,
		"]", `\]`,
		"(", `\(`,
		")", `\)`,
		"!", `\!`,
		"#", `\#`,
		">", `\>`,
		"|", `\|`,
		"~", `\~`,
	)
	return replacer.Replace(s)
}

// markdownText flattens untrusted text to one line and escapes it for markdown bodies.
// Flattening is the other half of escaping: a newline alone can forge a new list item
// or block quote, and escaping characters does not stop it.
func markdownText(s string, maxRunes int) string {
	return markdownEscape(OneLine(s, maxRunes))
}

// markdownTitle returns the message title (the IM title bar / card title); the content
// is the **unescaped original**.
//
// Escaping is deliberately left out here: this title is shared by four rendering
// contexts -- markdown bodies, Telegram HTML, Feishu card plain_text, and the generic
// webhook JSON plus the email subject. Every context has different escaping rules
// (markdown escapes inside HTML leave visible backslashes, inside JSON they corrupt the
// data), so escaping must be the responsibility of each output, see writeItem /
// feishuItemLines / telegramEscape. A markdown escape was once added to this shared
// function and Telegram messages ended up showing visible backslashes like `\(1\)`.
func markdownTitle(m Message) string {
	if m.Batch {
		_, heading := digestNoun(m.Items)
		return fmt.Sprintf("%s digest · %d items", heading, len(m.Items))
	}
	if len(m.Items) == 0 {
		return "Finding notification"
	}
	it := m.Items[0]
	return withBadge(it.Severity, OneLine(it.Title(), 0), "[%s] %s")
}

// markdownBody renders the message body and returns it along with the **number of items
// actually written**.
//
// The kept return value is how many items this delivery really delivered; the caller
// marks only those as delivered. Items blocked by the channel length limit must wait for
// the next batch instead of being marked successful along with the rest. That is exactly
// where "silent loss" comes from: the message was truncated but the delivery records say
// everything went out, so nothing reveals that the second half was never sent.
//
// maxBytes<=0 means unlimited.
func markdownBody(m Message, maxBytes int) (string, int) {
	if !m.Batch {
		if len(m.Items) == 0 {
			return "", 0
		}
		var b strings.Builder
		writeItem(&b, m.Items[0], "", true)
		// A single message is sent even when over-length (the final truncation is the
		// backstop): partial information about one finding beats sending nothing.
		return TruncateBytes(b.String(), maxBytes), 1
	}

	footer := ""
	if m.HomeURL != "" {
		footer = fmt.Sprintf("\n[View all in the platform](%s)\n", m.HomeURL)
	}
	kept := packItemCount(m.Items, maxBytes, markdownReservedBytes, footer, byteSize, func(it Item, idx int) string {
		var b strings.Builder
		writeItem(&b, it, fmt.Sprintf("%d. ", idx+1), false)
		return b.String()
	})

	items := m.Items[:kept]
	var b strings.Builder
	b.WriteString(markdownBatchIntro(m, items, len(m.Items)))
	for i, it := range items {
		writeItem(&b, it, fmt.Sprintf("%d. ", i+1), false)
	}
	b.WriteString(footer)
	return TruncateBytes(b.String(), maxBytes), kept
}

// markdownBatchIntro renders the start of a digest: time window, item count and severity
// distribution. With those, a reader can tell whether this batch needs attention right
// away without opening the platform.
//
// items are the ones that **actually fit**, total is the number this batch should hold.
// When the two differ the message must say **how many are still coming in the next
// message** -- otherwise the reader assumes the header number is everything, and the
// items that were never sent do not exist anywhere on screen.
func markdownBatchIntro(m Message, items []Item, total int) string {
	var b strings.Builder
	noun, _ := digestNoun(m.Items)
	if m.WindowMinutes > 0 {
		fmt.Fprintf(&b, "**%d new %s in the last %d minutes**", total, noun, m.WindowMinutes)
	} else {
		fmt.Fprintf(&b, "**%d new %s**", total, noun)
	}
	if extra := total - len(items); extra > 0 {
		fmt.Fprintf(&b, " (showing the first %d, the remaining %d continue in the next message)", len(items), extra)
	}
	// Give the distribution by severity so the reader sees at a glance whether anything
	// critical is in there. Only the items **actually included here** are counted, so
	// "Critical 3" matches the items countable below.
	counts := map[string]int{}
	for _, it := range items {
		counts[it.Severity]++
	}
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", SeverityLabel(sev), n))
		}
	}
	if len(parts) > 0 {
		b.WriteString("\n" + strings.Join(parts, " · "))
	}
	b.WriteString("\n\n")
	return b.String()
}

// writeItem renders a single finding item.
//
// prefix is the numbering used in the digest list; single=true renders the full version
// (with summary and back-link), while the digest list renders a one-line summary only --
// otherwise 50 items would turn into a long document.
//
// Every externally supplied value (title/class/asset/summary) goes through markdownText:
// flatten plus escape. The back-link is built from the administrator-configured
// public_base_url, is not untrusted content and must stay clickable, so it is emitted
// as-is.
func writeItem(b *strings.Builder, it Item, prefix string, single bool) {
	line := fmt.Sprintf("%s**%s**", prefix, withBadge(it.Severity, markdownText(it.Title(), 0), "%s · %s"))
	if it.IsProgram() {
		writeProgramItem(b, it, line, single)
		return
	}
	if !single {
		// Digest mode: one line, with assets and summary squeezed in after it.
		var extras []string
		if a := assetLine(it.Assets, maxAssetsShown); a != "" {
			extras = append(extras, markdownText(a, 0))
		}
		if it.Summary != "" {
			extras = append(extras, markdownText(it.Summary, 60))
		}
		if len(extras) > 0 {
			line += " - " + strings.Join(extras, " · ")
		}
		b.WriteString(line + "\n")
		return
	}
	b.WriteString(line + "\n")
	if it.IsStatusChange() {
		fmt.Fprintf(b, "**Status change**: %s -> %s\n",
			markdownText(StatusLabel(it.FromStatus), 0), markdownText(StatusLabel(it.ToStatus), 0))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		fmt.Fprintf(b, "**Type**: %s\n", markdownText(it.VulnClass, 0))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		fmt.Fprintf(b, "**Assets**: %s\n", markdownText(a, 0))
	}
	if it.Summary != "" {
		if s := markdownText(it.Summary, maxSummaryRunes); s != "" {
			fmt.Fprintf(b, "**Summary**: %s\n", s)
		}
	}
	if it.DetailURL != "" {
		fmt.Fprintf(b, "[View details](%s)\n", it.DetailURL)
	}
}

// writeProgramItem finishes a program alert whose headline line writeItem has already built.
//
// In a digest the headline is the whole entry: an asset list per alert would push the
// byte-limited channels over their cap after a handful of programs. A single alert prints
// its body one line per line, because the labelled "Summary" form flattens a list into one
// run-on sentence and cuts it at maxSummaryRunes.
func writeProgramItem(b *strings.Builder, it Item, headline string, single bool) {
	b.WriteString(headline + "\n")
	if !single {
		return
	}
	for _, line := range programBody(it) {
		b.WriteString(markdownText(line, 0) + "\n")
	}
	if it.DetailURL != "" {
		fmt.Fprintf(b, "[View details](%s)\n", it.DetailURL)
	}
	if label, link := programPageLink(it); link != "" {
		fmt.Fprintf(b, "[%s](%s)\n", markdownEscape(label), link)
	}
}
