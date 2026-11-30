package server

import (
	"log"
	"strings"
)

// restrictScopeExpansion closes the AtomStore hole: a task's authorized scope is the
// operator's declaration, never an agent's discovery. The planner loses add_task_scope
// (only the operator-facing main agent keeps it), and the worker prompt states that
// discovered hosts are candidates, not scope. APK-only tasks get a hint in
// maybeAutoDispatchMobile; the db authorization check refuses auto-scoped hosts for them.
func (s *Server) restrictScopeExpansion() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	for _, key := range []string{"worker", "planner", "mainagent", mobilePentestAgentKey} {
		if err := pg.AddAgentToToolBinding(key, []string{"declare_dependency_scope"}); err != nil {
			log.Printf("[scope] binding declare_dependency_scope to %s: %v", key, err)
		}
	}
	if err := pg.RemoveAgentFromTool("planner", "add_task_scope"); err != nil {
		log.Printf("[scope] unbinding add_task_scope from the planner: %v", err)
	}
	const flag = "scope_expansion_containment_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if a, err := pg.GetAgentByKey("worker"); err == nil && a != nil {
		if cur, err := pg.CurrentPrompt(a.ID); err == nil && !strings.Contains(cur, "**Scope containment**") {
			rule := "\n\n**Scope containment**: the task input defines the targets, and discovery does not widen them. A single target (example.com) authorizes only that host and the dependencies essential to testing it: do not enumerate subdomains and do not probe its siblings. A wildcard (*.example.com) authorizes that subtree and its essential dependencies, nothing outside it. The one exception is a dependency the target itself needs (an SPA on example.com calling target.api.example.railway.app): declare that exact host with declare_dependency_scope, citing the bundle/config line or captured request; never declare a wildcard or a sibling subdomain. Any other discovered host is a candidate, not scope: record it and stop. Requests through the task's recording proxy still count as testing."
			if _, err := pg.SavePrompt(a.ID, strings.TrimSpace(cur)+rule, "scope containment: discovery does not widen authorization", "system"); err != nil {
				log.Printf("[scope] adding the scope-containment rule to the worker prompt: %v", err)
				return
			}
			log.Printf("[scope] added scope containment rule to the worker prompt")
		}
	}
	_ = pg.SetSetting(flag, "true")
}
