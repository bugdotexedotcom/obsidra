// Package runctx carries the identity of the run a tool call belongs to. It lives in
// its own package so both the agent runtime (which attaches it) and the guard (which
// gates calls against the task's scope) can read it without an import cycle.
package runctx

import "context"

// Info identifies which run a tool call belongs to. The zero value means unknown.
type Info struct {
	TaskID        int64
	ExplorationID int64
	IntentID      int64
	SessionID     string
}

type key struct{}

// With attaches run attribution to ctx.
func With(ctx context.Context, info Info) context.Context {
	return context.WithValue(ctx, key{}, info)
}

// From reads the run attribution (zero value when none was attached).
func From(ctx context.Context) Info {
	if v, ok := ctx.Value(key{}).(Info); ok {
		return v
	}
	return Info{}
}
