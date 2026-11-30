package server

import (
	"context"

	"obsidra/agent"
	"obsidra/db"
)

// huntMemoryStore adapts the database to the agent-side HuntMemoryStore interface, so the
// recall tool never imports the server and the query lives in one place (db/hunt_memory.go).
type huntMemoryStore struct{ pg *db.DB }

func (h huntMemoryStore) SearchHuntMemory(ctx context.Context, q db.HuntMemoryQuery) ([]db.HuntMemory, error) {
	return h.pg.SearchHuntMemory(ctx, q)
}

func (h huntMemoryStore) SearchHuntMemoryClusters(ctx context.Context, q db.HuntMemoryQuery) ([]db.HuntMemoryCluster, error) {
	return h.pg.SearchHuntMemoryClusters(ctx, q)
}

// huntMemory returns the cross-task memory store for agents, or nil without a database.
func (s *Server) huntMemory() agent.HuntMemoryStore {
	pg := s.programsDB()
	if pg == nil {
		return nil
	}
	return huntMemoryStore{pg: pg}
}
