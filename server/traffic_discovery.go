package server

import (
	"context"
	"log"
	"sort"
	"strings"
	"time"

	"obsidra/db"
	"obsidra/traffic"
)

// trafficDiscoveryInterval is deliberately modest: the traffic index can hold
// millions of exchanges, and promotion is an idempotent merge, not a race.
const trafficDiscoveryInterval = 10 * time.Minute

// startTrafficDiscoveryLoop turnes captured traffic into endpoint assets for
// tasks whose authorized scope contains the observed host. This is the missing
// bridge behind "39k captured exchanges, 1.3k endpoint assets": the proxy saw
// surfaces the asset graph never learned about.
func (s *Server) startTrafficDiscoveryLoop(ctx context.Context) {
	go func() {
		// Do not compete with startup restores or the first planner round.
		timer := time.NewTimer(20 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		last := time.Now().Add(-24 * time.Hour)
		for {
			promoted, skipped := s.promoteCapturedEndpoints(ctx, last)
			if promoted > 0 || skipped > 0 {
				log.Printf("[discovery] traffic surface promotion: %d endpoint(s) upserted, %d candidate(s) outside active task scope", promoted, skipped)
			}
			last = time.Now()
			select {
			case <-ctx.Done():
				return
			case <-time.After(trafficDiscoveryInterval):
			}
		}
	}()
}

// promoteCapturedEndpoints reads parameterized exchanges captured since `since`
// and upserts them as endpoint assets attached to a matching active task.
func (s *Server) promoteCapturedEndpoints(ctx context.Context, since time.Time) (promoted, skipped int) {
	if s == nil || s.m == nil {
		return 0, 0
	}
	tr := s.m.Traffic()
	as := s.m.Assets()
	if tr == nil || as == nil || s.m.pg == nil {
		return 0, 0
	}
	candidates, err := tr.CapturedEndpoints(ctx, since, 50000)
	if err != nil {
		log.Printf("[discovery] captured endpoint read: %v", err)
		return 0, 0
	}
	scopes := s.trafficDiscoveryScopes(ctx)
	if len(scopes) == 0 {
		return 0, len(candidates)
	}
	for _, c := range candidates {
		tasks := captureCandidateTasks(c, scopes)
		if len(tasks) == 0 {
			skipped++
			continue
		}
		if _, err := as.UpsertEndpoint(db.UpsertEndpointReq{
			URL:    c.URL,
			Method: c.Method,
			Params: c.Params,
			TaskID: tasks[0],
		}); err != nil {
			log.Printf("[discovery] upsert %s %s: %v", c.Method, c.URL, err)
			skipped++
			continue
		}
		promoted++
	}
	return promoted, skipped
}

// trafficDiscoveryScopes returns the authorized scope rows of non-terminal tasks.
func (s *Server) trafficDiscoveryScopes(ctx context.Context) map[int64][]db.TaskScope {
	rows, err := s.m.pg.QueryContext(ctx, `SELECT id FROM tasks
WHERE deleted_at IS NULL AND COALESCE(status,'created') NOT IN ('done','failed','timeout','cancelled')`)
	if err != nil {
		log.Printf("[discovery] task list: %v", err)
		return nil
	}
	defer rows.Close()
	out := map[int64][]db.TaskScope{}
	as := s.m.Assets()
	for rows.Next() {
		var id int64
		if rows.Scan(&id) != nil {
			continue
		}
		if scopes, err := as.ListTaskScope(id); err == nil && len(scopes) > 0 {
			out[id] = scopes
		}
	}
	return out
}

// captureCandidateTasks returns every active task whose authorized scope contains
// the captured host. Deterministic order makes promotion reproducible.
func captureCandidateTasks(c traffic.CapturedEndpoint, scopes map[int64][]db.TaskScope) []int64 {
	host := strings.TrimSpace(c.Host)
	if host == "" {
		return nil
	}
	out := make([]int64, 0, 2)
	for taskID, rows := range scopes {
		if evidenceScopeAllows(rows, host) {
			out = append(out, taskID)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
