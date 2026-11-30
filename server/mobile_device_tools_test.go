package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// The tool schema uses snake_case; the handler must decode the same keys. Without
// json tags the mobile lane sent task_id="1957" and still got "task_id is required".
func TestMobileEnsureDeviceDecodesSnakeCaseTaskID(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := &Server{m: m}
	tool := s.toolMobileEnsureDevice()
	result, callErr := tool.Call(context.Background(), json.RawMessage(`{"task_id":"does-not-exist"}`), nil)
	if callErr != nil {
		t.Fatalf("tool call: %v", callErr)
	}
	body := result.Flatten()
	if strings.Contains(body, "task_id is required") {
		t.Fatalf("snake_case task_id was not decoded: %s", body)
	}
	if !strings.Contains(body, "task not found") {
		t.Fatalf("task lookup was not reached: %s", body)
	}
}
