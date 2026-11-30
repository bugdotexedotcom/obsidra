package server

import (
	"context"
	"time"

	"obsidra/agent"
	"obsidra/db"
)

// oobCollaborator adapts the database to the agent-side OOBCollaborator interface, so the
// tools never import the server and the queries live in one place (db/oob.go).
type oobCollaborator struct {
	pg   *db.DB
	base func() string
}

func (c oobCollaborator) NewOOBToken(ctx context.Context, taskID int64, purpose string, ttl time.Duration) (*db.OOBToken, error) {
	return c.pg.NewOOBToken(ctx, taskID, purpose, ttl)
}

func (c oobCollaborator) ListOOBHits(ctx context.Context, taskID int64, token string, afterID int64, limit int) ([]db.OOBHit, error) {
	return c.pg.ListOOBHits(ctx, taskID, token, afterID, limit)
}

func (c oobCollaborator) OOBPublicURL() string {
	if c.base == nil {
		return ""
	}
	return c.base()
}

// oobCollaborator returns the collaborator agents use, or nil when there is no database.
func (s *Server) oobCollaborator() agent.OOBCollaborator {
	pg := s.programsDB()
	if pg == nil {
		return nil
	}
	return oobCollaborator{pg: pg, base: s.oobPublicURL}
}
