package server

import "strings"

// clipHandoff bounds what a planner round's rationale contributes to the next
// round's prompt: the handoff is a note, not a transcript.
func clipHandoff(reason string) string {
	const maxRunes = 4000
	reason = strings.TrimSpace(reason)
	runes := []rune(reason)
	if len(runes) <= maxRunes {
		return reason
	}
	return string(runes[:maxRunes]) + " ... (truncated)"
}
