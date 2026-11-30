package server

import (
	"log"
	"time"
)

// captureHealthLoop warns while traffic capture is OFF but hunt intents are running:
// that combination silently makes every subsequent finding unverifiable (task 1955 lost
// two hours of evidence this way). The toggle guard prevents *new* silent disables; this
// alarm covers states persisted before the guard and settings changed out-of-band.
func (s *Server) captureHealthLoop() {
	t := time.NewTicker(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			if s.m == nil || s.m.pg == nil || s.m.TrafficEnabled() {
				continue
			}
			var running int
			if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE kind='intent' AND state='running'`).Scan(&running); err != nil {
				continue
			}
			if running > 0 {
				log.Printf("[capture-health] traffic capture is OFF with %d running intent(s): evidence is unrecordable and findings cannot be verified; enable capture or use ?force=1 only for non-evidence work", running)
			}
		}
	}
}
