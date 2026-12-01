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
			cycleStart := time.Now()
			promoted, skipped, ok := s.promoteCapturedEndpointsWithStatus(ctx, last)
			if promoted > 0 || skipped > 0 {
				log.Printf("[discovery] traffic surface promotion: %d endpoint(s) upserted, %d candidate(s) outside active task scope", promoted, skipped)
			}
			if ok {
				last = cycleStart
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(trafficDiscoveryInterval):
			}
		}
	}()
}

// promoteCapturedEndpoints reads parameterized exchanges captured since `since`
// and upserts them as endpoint assets attached to every matching active task.
func (s *Server) promoteCapturedEndpoints(ctx context.Context, since time.Time) (promoted, skipped int) {
	promoted, skipped, _ = s.promoteCapturedEndpointsWithStatus(ctx, since)
	return promoted, skipped
}

func (s *Server) promoteCapturedEndpointsWithStatus(ctx context.Context, since time.Time) (promoted, skipped int, ok bool) {
	if s == nil || s.m == nil {
		return 0, 0, false
	}
	tr := s.m.Traffic()
	as := s.m.Assets()
	if tr == nil || as == nil || s.m.pg == nil {
		return 0, 0, false
	}
	candidates, err := tr.CapturedEndpoints(ctx, since, 50000)
	if err != nil {
		log.Printf("[discovery] captured endpoint read: %v", err)
		return 0, 0, false
	}
	scopes := s.trafficDiscoveryScopes(ctx)
	if len(scopes) == 0 {
		return 0, len(candidates), true
	}
	for _, c := range candidates {
		tasks := captureCandidateTasks(c, scopes)
		if len(tasks) == 0 {
			skipped++
			continue
		}
		if !upsertCandidateAcrossTasksWithCanonical(
			c,
			tasks,
			func(req db.UpsertEndpointReq) (int64, error) {
				return as.UpsertEndpoint(req)
			},
			func(taskID int64, assetID *int64, rawURL, method string, params []map[string]any) error {
				_, cerr := s.m.pg.IngestCanonicalEndpoint(ctx, taskID, assetID, rawURL, method, "traffic", params)
				return cerr
			},
		) {
			skipped++
			continue
		}
		promoted++
	}
	return promoted, skipped, true
}

// upsertCandidateAcrossTasks attaches a discovered endpoint candidate to every
// active task whose authorized scope covers the host, rather than only tasks[0].
func upsertCandidateAcrossTasks(c traffic.CapturedEndpoint, tasks []int64, upsert func(db.UpsertEndpointReq) error) bool {
	return upsertCandidateAcrossTasksWithCanonical(
		c,
		tasks,
		func(req db.UpsertEndpointReq) (int64, error) {
			return 0, upsert(req)
		},
		nil,
	)
}

func upsertCandidateAcrossTasksWithCanonical(
	c traffic.CapturedEndpoint,
	tasks []int64,
	upsert func(db.UpsertEndpointReq) (int64, error),
	ingestCanonical func(taskID int64, assetID *int64, rawURL, method string, params []map[string]any) error,
) bool {
	anyOK := false
	for _, taskID := range tasks {
		assetID, err := upsert(db.UpsertEndpointReq{
			URL:    c.URL,
			Method: c.Method,
			Params: c.Params,
			TaskID: taskID,
		})
		if err != nil {
			log.Printf("[discovery] upsert %s %s for task %d: %v", c.Method, c.URL, taskID, err)
			continue
		}
		if ingestCanonical != nil {
			var aidPtr *int64
			if assetID > 0 {
				aid := assetID
				aidPtr = &aid
			}
			if cerr := ingestCanonical(taskID, aidPtr, c.URL, c.Method, c.Params); cerr != nil {
				log.Printf("[discovery] canonical ingest %s %s for task %d: %v", c.Method, c.URL, taskID, cerr)
			}
		}
		anyOK = true
	}
	return anyOK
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
