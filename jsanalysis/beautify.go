package jsanalysis

import (
	"bytes"
	"strings"
)

// BeautifyJS formats minified or densely packed JavaScript into readable,
// line-addressable source without corrupting string literals, template literals,
// comments, or regex literals. It is bounded and deterministic so hostile or
// multi-megabyte bundles cannot cause quadratic blowup.
//
// If the input already has readable line density (average line length <= 140
// bytes and max line <= 400 bytes), BeautifyJS returns a normalized copy
// preserving original line numbers.
func BeautifyJS(body []byte) []byte {
	if len(body) == 0 {
		return nil
	}
	if isAlreadyReadable(body) {
		return bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n"))
	}

	const maxBeautifyBytes = 4 << 20
	src := body
	if len(src) > maxBeautifyBytes {
		src = src[:maxBeautifyBytes]
	}

	var out bytes.Buffer
	out.Grow(len(src) + len(src)/6)

	indent := 0
	parenDepth := 0
	inForHeader := false
	forParenDepth := 0
	lineLen := 0

	writeIndent := func() {
		level := indent
		if level > 12 {
			level = 12
		}
		for k := 0; k < level; k++ {
			out.WriteString("  ")
		}
		lineLen = level * 2
	}
	writeNewline := func() {
		// Trim trailing spaces on the current line.
		b := out.Bytes()
		trim := len(b)
		for trim > 0 && (b[trim-1] == ' ' || b[trim-1] == '\t') {
			trim--
		}
		if trim != len(b) {
			out.Truncate(trim)
		}
		if out.Len() > 0 && out.Bytes()[out.Len()-1] != '\n' {
			out.WriteByte('\n')
		}
		lineLen = 0
	}

	const (
		stCode = iota
		stSingle
		stDouble
		stTemplate
		stLineComment
		stBlockComment
	)
	state := stCode

	for i := 0; i < len(src); {
		c := src[i]
		switch state {
		case stCode:
			if c == '\r' {
				i++
				continue
			}
			if c == '\n' {
				writeNewline()
				i++
				continue
			}
			// Collapse leading whitespace at start of a new line.
			if lineLen == 0 && (c == ' ' || c == '\t') {
				i++
				continue
			}
			// Comments
			if c == '/' && i+1 < len(src) && src[i+1] == '/' {
				if lineLen == 0 {
					writeIndent()
				}
				out.WriteString("//")
				lineLen += 2
				i += 2
				state = stLineComment
				continue
			}
			if c == '/' && i+1 < len(src) && src[i+1] == '*' {
				if lineLen == 0 {
					writeIndent()
				}
				out.WriteString("/*")
				lineLen += 2
				i += 2
				state = stBlockComment
				continue
			}
			// Regex literal: copy whole without touching internal punctuation.
			if c == '/' && regexCanStartAt(src, i) {
				end := skipRegexLiteral(src, i)
				if lineLen == 0 {
					writeIndent()
				}
				out.Write(src[i:end])
				lineLen += end - i
				i = end
				continue
			}
			// Strings / template literals
			if c == '\'' || c == '"' || c == '`' {
				if lineLen == 0 {
					writeIndent()
				}
				out.WriteByte(c)
				lineLen++
				i++
				switch c {
				case '\'':
					state = stSingle
				case '"':
					state = stDouble
				case '`':
					state = stTemplate
				}
				continue
			}

			// Track `for (...)` so semicolons inside a for-header stay on one line.
			if c == 'f' && i+3 <= len(src) && string(src[i:i+3]) == "for" &&
				(i == 0 || !isIdentifierByte(src[i-1])) &&
				(i+3 == len(src) || !isIdentifierByte(src[i+3])) {
				// Peek past whitespace for `(` or `await (`
				j := i + 3
				for j < len(src) && (src[j] == ' ' || src[j] == '\t') {
					j++
				}
				if j+5 < len(src) && string(src[j:j+5]) == "await" && !isIdentifierByte(src[j+5]) {
					j += 5
					for j < len(src) && (src[j] == ' ' || src[j] == '\t') {
						j++
					}
				}
				if j < len(src) && src[j] == '(' {
					inForHeader = true
					forParenDepth = parenDepth
				}
			}

			switch c {
			case '(':
				if lineLen == 0 {
					writeIndent()
				}
				parenDepth++
				out.WriteByte(c)
				lineLen++
				i++
			case ')':
				if lineLen == 0 {
					writeIndent()
				}
				if parenDepth > 0 {
					parenDepth--
				}
				if inForHeader && parenDepth <= forParenDepth {
					inForHeader = false
				}
				out.WriteByte(c)
				lineLen++
				i++
			case '{':
				if lineLen == 0 {
					writeIndent()
				}
				out.WriteByte('{')
				lineLen++
				// Keep empty `{}` on one line.
				next := nextNonSpace(src, i+1)
				if next < len(src) && src[next] == '}' {
					out.WriteByte('}')
					lineLen++
					i = next + 1
					continue
				}
				indent++
				writeNewline()
				i++
			case '}':
				if indent > 0 {
					indent--
				}
				if lineLen > 0 {
					writeNewline()
				}
				writeIndent()
				out.WriteByte('}')
				lineLen++
				next := nextNonSpace(src, i+1)
				// Keep `},`, `);`, `})`, `} else`, `} catch`, `} finally` compact.
				if next < len(src) && (src[next] == ';' || src[next] == ',' || src[next] == ')' || src[next] == ']') {
					i++
					continue
				}
				if hasKeywordAt(src, next, "else") || hasKeywordAt(src, next, "catch") ||
					hasKeywordAt(src, next, "finally") || hasKeywordAt(src, next, "while") {
					out.WriteByte(' ')
					lineLen++
					i = next
					continue
				}
				writeNewline()
				i++
			case ';':
				if lineLen == 0 {
					writeIndent()
				}
				out.WriteByte(';')
				lineLen++
				if !inForHeader {
					writeNewline()
				} else {
					out.WriteByte(' ')
					lineLen++
				}
				i++
			case ',':
				if lineLen == 0 {
					writeIndent()
				}
				out.WriteByte(',')
				lineLen++
				if lineLen >= 180 && parenDepth <= 1 {
					writeNewline()
				} else if i+1 < len(src) && src[i+1] != ' ' && src[i+1] != '\n' {
					out.WriteByte(' ')
					lineLen++
				}
				i++
			default:
				if lineLen == 0 {
					writeIndent()
				}
				out.WriteByte(c)
				lineLen++
				i++
			}

		case stSingle, stDouble:
			quote := byte('\'')
			if state == stDouble {
				quote = '"'
			}
			out.WriteByte(c)
			lineLen++
			if c == '\\' && i+1 < len(src) {
				out.WriteByte(src[i+1])
				lineLen++
				i += 2
				continue
			}
			if c == quote || c == '\n' {
				if c == '\n' {
					lineLen = 0
				}
				state = stCode
			}
			i++

		case stTemplate:
			out.WriteByte(c)
			if c == '\n' {
				lineLen = 0
			} else {
				lineLen++
			}
			if c == '\\' && i+1 < len(src) {
				out.WriteByte(src[i+1])
				lineLen++
				i += 2
				continue
			}
			if c == '`' {
				state = stCode
			}
			i++

		case stLineComment:
			out.WriteByte(c)
			if c == '\n' {
				lineLen = 0
				state = stCode
			} else {
				lineLen++
			}
			i++

		case stBlockComment:
			if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				out.WriteString("*/")
				lineLen += 2
				i += 2
				state = stCode
				continue
			}
			out.WriteByte(c)
			if c == '\n' {
				lineLen = 0
			} else {
				lineLen++
			}
			i++
		}
	}

	return out.Bytes()
}

func isAlreadyReadable(body []byte) bool {
	if len(body) <= 200 {
		return true
	}
	lines := 1
	maxLine := 0
	cur := 0
	for _, b := range body {
		if b == '\n' {
			lines++
			if cur > maxLine {
				maxLine = cur
			}
			cur = 0
		} else {
			cur++
		}
	}
	if cur > maxLine {
		maxLine = cur
	}
	avg := len(body) / lines
	return avg <= 140 && maxLine <= 400
}

func nextNonSpace(src []byte, i int) int {
	for i < len(src) && (src[i] == ' ' || src[i] == '\t' || src[i] == '\r' || src[i] == '\n') {
		i++
	}
	return i
}

func hasKeywordAt(src []byte, idx int, kw string) bool {
	if idx < 0 || idx+len(kw) > len(src) {
		return false
	}
	if string(src[idx:idx+len(kw)]) != kw {
		return false
	}
	if idx+len(kw) < len(src) && isIdentifierByte(src[idx+len(kw)]) {
		return false
	}
	return true
}

// ExtractCodeWindow returns 1-based line-numbered text from a beautified source
// starting at startLine (1-based) for up to limit lines, along with totalLines.
func ExtractCodeWindow(text string, startLine, limit int) (snippet string, totalLines int) {
	lines := strings.Split(text, "\n")
	totalLines = len(lines)
	if startLine < 1 {
		startLine = 1
	}
	if limit <= 0 {
		limit = 150
	}
	if limit > 400 {
		limit = 400
	}
	if startLine > totalLines {
		return "", totalLines
	}
	end := startLine - 1 + limit
	if end > totalLines {
		end = totalLines
	}
	var b strings.Builder
	for i := startLine - 1; i < end; i++ {
		line := lines[i]
		if len(line) > 500 {
			line = line[:500] + " ...[truncated]"
		}
		b.WriteString(itoaLine(i + 1))
		b.WriteString(": ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String(), totalLines
}

func itoaLine(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
