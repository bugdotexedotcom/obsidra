package server

import (
	"testing"
)

func TestHostToolsIncludesDeclareDependencyScope(t *testing.T) {
	s := &Server{}
	for _, tool := range s.orchestrationTools() {
		if tool != nil && tool.Name() == "declare_dependency_scope" {
			schema := tool.InputSchema()
			req, _ := schema["required"].([]string)
			for _, r := range req {
				if r == "task_id" {
					t.Fatal("declare_dependency_scope must not require task_id (it defaults from RunInfo/runctx)")
				}
			}
			return
		}
	}
	t.Fatal("orchestrationTools() is missing declare_dependency_scope")
}
