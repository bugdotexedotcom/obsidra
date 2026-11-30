package notify

import (
	"strings"
	"unicode/utf8"
)

const ellipsis = "…"

// TruncateBytes cuts s to at most max bytes, guaranteeing the result is valid UTF-8
// with no character split in half.
//
// Why cutting on a character boundary is mandatory: the WeCom group robot's markdown
// has a hard limit of 4096 **bytes** (not characters), and one Chinese character is 3
// bytes. A plain byte slice would cut a character in half and produce invalid UTF-8 --
// the platform then either rejects the whole message or renders replacement boxes. The
// approach here is to walk back from the budget position to the nearest rune start byte
// (utf8.RuneStart rejects continuation bytes 0b10xxxxxx).
//
// max<=0 means unlimited. The ellipsis is appended after truncation unless max is too
// small to hold it.
func TruncateBytes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	budget := max - len(ellipsis)
	suffix := ellipsis
	if budget < 0 {
		// max is shorter than the ellipsis itself: drop the ellipsis and cut plainly so
		// the result does not end up over max.
		budget = max
		suffix = ""
	}
	cut := budget
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

// OneLine flattens multi-line text to a single line: collapse all whitespace, then
// truncate by character count. Used for IM message title lines -- summaries often
// contain newlines, and dropping them into a table or title breaks the layout.
// max<=0 means no length limit.
func OneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	return TruncateRunes(s, max)
}

// TruncateRunes cuts s to at most max characters (not bytes), appending an ellipsis
// when it has to cut. max<=0 means no limit.
//
// The difference from TruncateBytes is the platform's unit: WeCom limits by bytes,
// Telegram limits by character count. Using the wrong unit raises no error, it just
// makes the message far shorter than expected (1 Chinese character = 3 bytes, so 4096
// bytes leaves about 1365 characters), which is why both functions must stay and be
// chosen per channel.
func TruncateRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 1 {
		return string(runes[:max])
	}
	return string(runes[:max-1]) + ellipsis
}

// TruncateHTML truncates an HTML fragment by character count while guaranteeing it
// never leaves half a tag behind.
//
// Cutting HTML by characters directly can produce a fragment like `<a href="htt`,
// which a platform parser either rejects outright or swallows into an attribute value.
// The approach here: truncate by characters first, then check whether the tail holds an
// unclosed `<` and back up to before it.
//
// No tag balancing (appending </b> and friends): Telegram's HTML parser closes
// unclosed tags automatically, and implementing balancing means handling quoted
// attribute values, comments and self-closing tags -- complexity out of proportion to
// the gain.
func TruncateHTML(s string, max int) string {
	if max <= 0 || len([]rune(s)) <= max {
		return s
	}
	cut := TruncateRunes(s, max)
	// If the tail is a fragment starting at `<` (no `>` after the last `<`), back up to
	// before the `<`.
	if lt := strings.LastIndex(cut, "<"); lt >= 0 && !strings.Contains(cut[lt:], ">") {
		cut = cut[:lt]
	}
	// If the tail is a cut HTML entity (such as `&amp;` reduced to `&amp`), back up the
	// same way. An entity fragment can make an entity-only parser reject the **whole
	// message** -- an over-long digest is common enough that losing the entire
	// notification over this is not worth it.
	if amp := strings.LastIndex(cut, "&"); amp >= 0 && !strings.Contains(cut[amp:], ";") {
		cut = cut[:amp]
	}
	return cut
}

// packItemCount works out how many items fit **whole** within the budget, so a digest
// can be packed item by item.
//
// Why pack whole items instead of rendering everything and truncating: truncation makes
// the second half of the items disappear out of thin air while their delivery records
// are still marked delivered -- not visible in the message, not visible in the delivery
// history, and the findings are simply gone. With item-wise packing the items that do
// not fit stay in the database for the next batch, and the kept value the caller
// receives is exactly how many items this message actually delivered.
//
// Parameters: maxSize<=0 means unlimited; reserve is the amount set aside for the
// message header/footer; size measures (the unit differs per platform: WeCom/DingTalk
// by bytes, Telegram by character count -- using the wrong unit raises no error, it
// just squeezes the message far below the limit); render turns item idx into its actual
// text, since length varies with content and cannot be estimated.
//
// Always returns at least 1 (as long as items remain). A single extremely long item must
// still be sent and left to the caller's final truncation, otherwise one oversized
// finding would block the whole batch forever.
func packItemCount(items []Item, maxSize, reserve int, footer string, size func(string) int, render func(Item, int) string) int {
	if maxSize <= 0 {
		return len(items)
	}
	budget := maxSize - reserve - size(footer)
	if budget < 0 {
		budget = 0
	}
	used := 0
	for i, it := range items {
		used += size(render(it, i))
		if used > budget && i > 0 {
			return i
		}
	}
	return len(items)
}

// byteSize / runeSize are the two units packItemCount can measure in, named so call
// sites do not contain a bare func(s string) int closure where the unit is impossible
// to spot at a glance.
func byteSize(s string) int { return len(s) }
func runeSize(s string) int { return utf8.RuneCountInString(s) }

// assetLine renders an asset list as one display line, omitting the rest and noting the
// total when more than limit are present. A finding can be anchored to dozens of
// assets, and listing them all would blow up the message.
func assetLine(assets []string, limit int) string {
	if len(assets) == 0 {
		return ""
	}
	if limit <= 0 || len(assets) <= limit {
		return strings.Join(assets, ", ")
	}
	// No parentheses here: markdown escapes them and the visible backslashes would look
	// like a bug in the message.
	return strings.Join(assets[:limit], ", ") + " and " + itoa(len(assets)-limit) + " more, " + itoa(len(assets)) + " total"
}

// itoa is a short alias for strconv.Itoa, used only for assembling display text so
// strconv does not have to be imported everywhere.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
