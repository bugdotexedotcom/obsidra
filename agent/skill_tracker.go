package agent

import (
	"context"
	"sync/atomic"
)

// skillUseTracker is a per-run flag the Skill meta-tool marks when the model
// actually loads a skill. The planner uses it to enforce its own methodology
// requirement: the situation names a skill every round, but across task 467/468
// the model never called Skill (0 calls), so the requirement is checked at the
// decision point (add_intent) instead of only suggested in prose.
type skillUseTracker struct {
	used atomic.Bool
	last atomic.Value // string: the skill name loaded by the most recent successful call
}

type skillUseTrackerKey struct{}

// SkillUseTracker reports whether a skill was loaded in this run.
type SkillUseTracker = skillUseTracker

// Used reports whether the Skill tool was invoked successfully.
func (t *SkillUseTracker) Used() bool {
	if t == nil {
		return false
	}
	return t.used.Load()
}

// WithSkillUseTracker installs the per-run flag on the context. The server's Skill
// tool wrapper calls MarkSkillUsed, so the flag travels with the run context.
func WithSkillUseTracker(ctx context.Context) (context.Context, *SkillUseTracker) {
	tracker := &skillUseTracker{}
	return context.WithValue(ctx, skillUseTrackerKey{}, tracker), tracker
}

// MarkSkillUsed records a successful Skill invocation in the current run.
func MarkSkillUsed(ctx context.Context, name string) {
	if tracker, ok := ctx.Value(skillUseTrackerKey{}).(*skillUseTracker); ok && tracker != nil {
		tracker.used.Store(true)
		if name != "" {
			tracker.last.Store(name)
		}
	}
}

// LastSkill reports the skill loaded by the most recent successful Skill call.
func (t *SkillUseTracker) LastSkill() string {
	if t == nil {
		return ""
	}
	if v, ok := t.last.Load().(string); ok {
		return v
	}
	return ""
}

// SkillUsed reports whether a skill was loaded in the current run.
func SkillUsed(ctx context.Context) bool {
	tracker, _ := ctx.Value(skillUseTrackerKey{}).(*skillUseTracker)
	return tracker.Used()
}
