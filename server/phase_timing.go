package server

import (
	"log"
	"time"
)

// phaseSlowThreshold bounds what counts as a slow phase. Below it the phase log
// stays silent: the point is to name the slow stage during an incident, not to
// add a line per request.
const phaseSlowThreshold = 300 * time.Millisecond

// logPhase records how long one stage of a request handler took. Timings stay
// silent unless the stage is slow, so the log only appears when it is useful.
func logPhase(handler, phase string, started time.Time) {
	if d := time.Since(started); d >= phaseSlowThreshold {
		log.Printf("[slow-phase] %s %s took %s", handler, phase, d.Round(time.Millisecond))
	}
}
