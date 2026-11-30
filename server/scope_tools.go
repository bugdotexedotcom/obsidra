package server

import (
	"context"
	"encoding/json"
	"strings"

	actool "obsidra-sdk/tool"
)

// toolDeclareDependencyScope lets an agent ask for the one host the target's own app
// depends on (e.g. an SPA on example.com calling https://target.api.example.railway.app)
// to be authorized for testing. It is deliberately exact-host only: no wildcard, no
// sibling subdomains, and the evidence must come from the app's own bundle/config or a
// captured request, so scope is declared rather than widened by enumeration.
func (s *Server) toolDeclareDependencyScope() actool.CoreTool {
	return wrTool("declare_dependency_scope",
		"Declare an essential dependency of an authorized target as exact-host scope (for example an SPA on example.com calling https://target.api.example.railway.app/api). Use evidence from the target's own bundle/config or a captured request. Exact host only: no wildcards and no sibling subdomains. This authorizes testing that API host; it is not a way to enumerate infrastructure.",
		objSchema(map[string]any{
			"task_id":  strParam("current task id"),
			"host":     strParam("exact dependency host, e.g. target.api.example.railway.app (no wildcard)"),
			"evidence": strParam("where the target's own app declares/uses it: bundle URL, config line, or captured request URL"),
		}, "task_id", "host", "evidence"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ TaskID, Host, Evidence string }
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			if strings.TrimSpace(a.TaskID) == "" || strings.TrimSpace(a.Host) == "" {
				return actool.Errorf("task_id and host are required"), nil
			}
			if len(strings.TrimSpace(a.Evidence)) < 8 {
				return actool.Errorf("evidence is required: cite the bundle/config line or captured request that proves the target uses this host"), nil
			}
			if s.m == nil || s.m.Assets() == nil {
				return actool.Errorf("asset scope is unavailable"), nil
			}
			taskID, err := parseTaskID(a.TaskID)
			if err != nil || taskID <= 0 {
				return actool.Errorf("invalid task_id"), nil
			}
			row, err := s.m.Assets().AddTaskDependencyScope(taskID, a.Host, a.Evidence)
			if err != nil {
				return actool.Errorf("dependency not added: " + err.Error()), nil
			}
			return actool.Text("Dependency authorized (exact host): " + row.Domain + ". Test only the endpoints this dependency actually serves; siblings and wildcards stay out of scope."), nil
		})
}
