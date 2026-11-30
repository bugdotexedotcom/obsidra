package server

import (
	"context"
	"log"
	"strconv"
	"time"
)

// Task idle checkpoint: stop a task that has produced no qualifying finding for
// its configured NoResultSeconds, so a run that lost the thread does not burn
// budget until the timeout.
const noResultPollInterval = 30 * time.Second

// noResultDue reports whether the idle window has elapsed without a qualifying
// finding and no checkpoint was claimed yet.
func (e *Engine) noResultDue(ctx context.Context, t *Task) (bool, error) {
	if t == nil || t.NoResultSeconds <= 0 || e.m == nil || e.m.pg == nil {
		return false, nil
	}
	taskID, parseErr := strconv.ParseInt(t.ID, 10, 64)
	if parseErr != nil {
		return false, nil
	}
	checked, err := e.m.pg.NoResultChecked(ctx, taskID)
	if err != nil || checked {
		return false, err
	}
	last, ok, err := e.m.pg.LastQualifyingFindingAt(ctx, taskID)
	if err != nil {
		return false, err
	}
	baseline := time.Unix(t.CreatedAt, 0)
	if ok {
		baseline = last
	}
	return time.Since(baseline) >= time.Duration(t.NoResultSeconds)*time.Second, nil
}

// startNoResultCoordinator launches the per-task idle watcher once.
func (e *Engine) startNoResultCoordinator(ctx context.Context, t *Task) {
	if t == nil || t.NoResultSeconds <= 0 {
		return
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.noResultStarted.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	runTaskRoutine(rt, func(loopCtx context.Context) { e.noResultCoordinator(loopCtx, t) })
}

// noResultCoordinator polls the idle window and settles the task once it has
// elapsed. A paused or queued task is left alone: the operator stopped it on
// purpose, and settleTask would fight that.
func (e *Engine) noResultCoordinator(ctx context.Context, t *Task) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		taskID, parseErr := strconv.ParseInt(t.ID, 10, 64)
		if parseErr != nil {
			return
		}
		lifecycle := t.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) {
			return
		}
		if lifecycle.Paused || lifecycle.Queued {
			if sleepCtx(ctx, noResultPollInterval) {
				return
			}
			continue
		}
		due, err := e.noResultDue(ctx, t)
		if err != nil {
			log.Printf("[no-result] task %s: checkpoint read failed: %v", t.ID, err)
		} else if due {
			claimed, claimErr := e.m.pg.ClaimNoResultCheckpoint(ctx, taskID)
			if claimErr != nil {
				log.Printf("[no-result] task %s: checkpoint claim failed: %v", t.ID, claimErr)
			} else if claimed {
				log.Printf("[no-result] task %s: no qualifying finding for %s, settling", t.ID, time.Duration(t.NoResultSeconds)*time.Second)
				e.settleTask(ctx, t)
				return
			}
		}
		if sleepCtx(ctx, noResultPollInterval) {
			return
		}
	}
}
