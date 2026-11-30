package server

import (
	"strings"

	pgdb "obsidra/db"
	"obsidra/requestpolicy"
)

// browserUAForLease resolves the engine identity for one browser lease, appending the
// program-required User-Agent suffix (e.g. "(h1)") from the task's description. The
// browser engine is otherwise identity-global, which is why program traffic from
// browser sessions used to be non-compliant.
func browserUAForLease(pg *pgdb.DB, lease pgdb.BrowserLease) string {
	base := requestpolicy.ResolveAssessmentUserAgent("")
	if pg == nil || lease.TaskID <= 0 {
		return base
	}
	task, err := pg.GetTask(lease.TaskID)
	if err != nil || task == nil {
		return base
	}
	suffix := resolveTaskUASuffix(pg, task.Description)
	if suffix == "" || strings.HasSuffix(base, suffix) {
		return base
	}
	return base + " " + suffix
}
