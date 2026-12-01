package server

import (
	"context"
	"encoding/json"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/runctx"
)

// toolDeclareDependencyScope lets an agent ask for the one host the target's own app
// depends on (e.g. an SPA on example.com calling https://target.api.example.railway.app,
// a first-party CDN serving the target's compiled JS bundles, or a self-provisioned
// tenant subdomain created during the run) to be authorized for testing. It is
// deliberately exact-host only: no wildcard, no sibling enumeration, and the evidence
// must come from the app's own bundle/config or a captured request.
func (s *Server) toolDeclareDependencyScope() actool.CoreTool {
	return wrTool("declare_dependency_scope",
		"Declare an essential dependency or self-provisioned tenant host of an authorized target as exact-host scope (for example: an SPA on example.com calling https://target.api.example.railway.app/api, a CDN host serving the target's compiled JS bundle, or a <tenant>.example.com sandbox store you just provisioned). Cite concrete evidence from the target's HTML/JS bundle, config, or a captured request. Exact host only: no wildcards and no sibling enumeration.",
		objSchema(map[string]any{
			"task_id":  strParam("optional task id (defaults to the current task run)"),
			"host":     strParam("exact dependency or self-provisioned tenant host, e.g. d11s7fcxy18ubx.cloudfront.net or mytenant.example.com (no wildcard)"),
			"evidence": strParam("where the target's own app declares/uses/provisions it: script src, bundle config line, or captured request/response URL"),
		}, "host", "evidence"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ TaskID, Host, Evidence string }
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			if strings.TrimSpace(a.Host) == "" {
				return actool.Errorf("host is required"), nil
			}
			if len(strings.TrimSpace(a.Evidence)) < 8 {
				return actool.Errorf("evidence is required: cite the bundle/config line or captured request that proves the target uses this host"), nil
			}
			if s.m == nil || s.m.Assets() == nil {
				return actool.Errorf("asset scope is unavailable"), nil
			}
			var taskID int64
			if strings.TrimSpace(a.TaskID) != "" {
				var err error
				taskID, err = parseTaskID(a.TaskID)
				if err != nil || taskID <= 0 {
					return actool.Errorf("invalid task_id"), nil
				}
			} else {
				taskID = agent.RunInfoFrom(ctx).TaskID
				if taskID <= 0 {
					taskID = runctx.From(ctx).TaskID
				}
			}
			if taskID <= 0 {
				return actool.Errorf("task_id is required when not running inside a task"), nil
			}
			row, err := s.m.Assets().AddTaskDependencyScope(taskID, a.Host, a.Evidence)
			if err != nil {
				return actool.Errorf("dependency not added: " + err.Error()), nil
			}
			return actool.Text("Dependency authorized (exact host): " + row.Domain + ". Test only the endpoints this dependency actually serves; siblings and wildcards stay out of scope."), nil
		})
}
