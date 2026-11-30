package server

import (
	"context"
	"encoding/json"
	"strings"

	"obsidra-sdk/permission"
	"obsidra/agent"
	"obsidra/intercept"
)

// wireVisionApproval connects the analyze_image tool to the real approval workflow. A
// screenshot is sent to a third-party vision provider, and a rendered page can carry a
// session token, another customer's record or an internal panel, so every call is approved
// explicitly instead of relying on the profile having been configured once. Declining the
// prompt (or the prompt timing out) denies the call before any image bytes move.
func wireVisionApproval(m *Manager) {
	if m == nil || m.interceptor == nil {
		agent.AuthorizeVisionAnalysis = nil
		return
	}
	agent.AuthorizeVisionAnalysis = func(ctx context.Context, metadata json.RawMessage) permission.Decision {
		// Auto-approve is an explicit operator decision, read on every call so switching it
		// takes effect immediately instead of at the next restart.
		if visionAutoApproveFor(m) {
			return permission.Allowed()
		}
		ctx = intercept.WithCall(ctx, "analyze_image", metadata)
		decision := intercept.Decision{
			Action:        "ask",
			Message:       "approve sending this image to the vision provider",
			TimeoutAction: "deny",
		}
		if m.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), decision, "analyze_image", metadata) {
			return permission.Allowed()
		}
		return permission.Denied("image analysis was not approved, so nothing was sent")
	}
}

// visionAutoApproveFor reads the approval mode without a *Server (the authorizer is a package
// level hook, so it only has the manager).
func visionAutoApproveFor(m *Manager) bool {
	if m == nil || m.pg == nil {
		return false
	}
	raw, ok, err := m.pg.GetSetting(visionAutoApproveSetting)
	if err != nil || !ok {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(raw), "true")
}
