package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeBackend records calls and returns fixed data, so the protocol tests do not
// depend on a database.
type fakeBackend struct {
	tasks      []TaskSummary
	detail     TaskDetail
	findings   []FindingSummary
	companies  []CompanySummary
	categories []CategorySummary
	profiles   []ProfileSummary
	err        error
	calls      []string
	lastLimit  int
}

func (f *fakeBackend) ListTasks(context.Context) ([]TaskSummary, error) {
	f.calls = append(f.calls, "list_tasks")
	return f.tasks, f.err
}

func (f *fakeBackend) GetTask(_ context.Context, id string) (TaskDetail, error) {
	f.calls = append(f.calls, "get_task:"+id)
	if f.err != nil {
		return TaskDetail{}, f.err
	}
	return f.detail, nil
}

func (f *fakeBackend) ListTaskFindings(_ context.Context, taskID string, limit int) ([]FindingSummary, error) {
	f.calls = append(f.calls, "list_task_findings:"+taskID)
	f.lastLimit = limit
	return f.findings, f.err
}

func (f *fakeBackend) ListCompanies(context.Context) ([]CompanySummary, error) {
	f.calls = append(f.calls, "list_companies")
	return f.companies, f.err
}

func (f *fakeBackend) ListTaskCategories(context.Context) ([]CategorySummary, error) {
	f.calls = append(f.calls, "list_task_categories")
	return f.categories, f.err
}

func (f *fakeBackend) ListLLMProfiles(context.Context) ([]ProfileSummary, error) {
	f.calls = append(f.calls, "list_llm_profiles")
	return f.profiles, f.err
}

func (f *fakeBackend) PauseTask(_ context.Context, id string) (TaskControl, error) {
	f.calls = append(f.calls, "pause_task:"+id)
	if f.err != nil {
		return TaskControl{}, f.err
	}
	return TaskControl{ID: id, Paused: true, Status: "paused"}, nil
}

func (f *fakeBackend) ResumeTask(_ context.Context, id string) (TaskControl, error) {
	f.calls = append(f.calls, "resume_task:"+id)
	if f.err != nil {
		return TaskControl{}, f.err
	}
	return TaskControl{ID: id, Paused: false, Status: "running"}, nil
}

func (f *fakeBackend) SpawnTask(_ context.Context, req SpawnRequest) (SpawnResult, error) {
	f.calls = append(f.calls, "spawn_task:"+req.Description+":"+req.Goal+":"+req.Name)
	if f.err != nil {
		return SpawnResult{}, f.err
	}
	return SpawnResult{ID: "55", Name: req.Name, Status: "queued"}, nil
}

func (f *fakeBackend) AddTaskHint(_ context.Context, id, text string) (HintResult, error) {
	f.calls = append(f.calls, "add_task_hint:"+id+":"+text)
	if f.err != nil {
		return HintResult{}, f.err
	}
	return HintResult{ID: id, Added: true}, nil
}

func testHandler(t *testing.T, b Backend, scopes map[Scope]bool) *Handler {
	t.Helper()
	auth := func(r *http.Request) (map[Scope]bool, error) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			return nil, errors.New("bad token")
		}
		return scopes, nil
	}
	return New(b, auth, "obsidra-test", "v0.0.0")
}

func post(t *testing.T, h *Handler, body string, auth bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	if auth {
		req.Header.Set("Authorization", "Bearer test-token")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

type rpcReply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func decodeReply(t *testing.T, rec *httptest.ResponseRecorder) rpcReply {
	t.Helper()
	var out rpcReply
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response is not JSON-RPC: %v (%s)", err, rec.Body.String())
	}
	return out
}

func TestInitialize(t *testing.T) {
	h := testHandler(t, &fakeBackend{}, map[Scope]bool{ScopeRead: true})
	rec := post(t, h, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"test","version":"1"}}}`, true)
	if rec.Code != 200 {
		t.Fatalf("initialize = %d, body %s", rec.Code, rec.Body.String())
	}
	out := decodeReply(t, rec)
	if out.Error != nil {
		t.Fatalf("initialize error: %+v", out.Error)
	}
	var res initializeResult
	if err := json.Unmarshal(out.Result, &res); err != nil {
		t.Fatalf("initialize result: %v", err)
	}
	if res.ProtocolVersion == "" || res.ServerInfo.Name != "obsidra-test" {
		t.Fatalf("initialize result = %+v", res)
	}
	if _, ok := res.Capabilities["tools"]; !ok {
		t.Fatalf("initialize result advertises no tools capability: %+v", res.Capabilities)
	}
}

func TestPing(t *testing.T) {
	h := testHandler(t, &fakeBackend{}, map[Scope]bool{ScopeRead: true})
	rec := post(t, h, `{"jsonrpc":"2.0","id":2,"method":"ping"}`, true)
	out := decodeReply(t, rec)
	if out.Error != nil || rec.Code != 200 {
		t.Fatalf("ping = %d %+v", rec.Code, out.Error)
	}
}

func TestNotificationIsAcknowledgedWithoutBody(t *testing.T) {
	h := testHandler(t, &fakeBackend{}, map[Scope]bool{ScopeRead: true})
	rec := post(t, h, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, true)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("notification = %d, want 202", rec.Code)
	}
	if strings.TrimSpace(rec.Body.String()) != "" {
		t.Fatalf("notification got a body: %q", rec.Body.String())
	}
}

func TestToolsList(t *testing.T) {
	h := testHandler(t, &fakeBackend{}, map[Scope]bool{ScopeRead: true})
	rec := post(t, h, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, true)
	out := decodeReply(t, rec)
	var res struct {
		Tools []toolDefinition `json:"tools"`
	}
	if err := json.Unmarshal(out.Result, &res); err != nil {
		t.Fatalf("tools/list result: %v", err)
	}
	if len(res.Tools) == 0 {
		t.Fatal("tools/list returned no tools")
	}
	for _, tl := range res.Tools {
		if tl.Name == "" || tl.Description == "" || len(tl.InputSchema) == 0 {
			t.Errorf("incomplete tool definition: %+v", tl)
		}
		if !json.Valid(tl.InputSchema) {
			t.Errorf("tool %q inputSchema is not valid JSON", tl.Name)
		}
	}
}

func TestToolsCallListTasks(t *testing.T) {
	b := &fakeBackend{tasks: []TaskSummary{{ID: "7", Description: "example", Status: "running", CreatedAt: time.Unix(1, 0)}}}
	h := testHandler(t, b, map[Scope]bool{ScopeRead: true})
	rec := post(t, h, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_tasks","arguments":{}}}`, true)
	out := decodeReply(t, rec)
	if out.Error != nil {
		t.Fatalf("tools/call error: %+v", out.Error)
	}
	var res callResult
	if err := json.Unmarshal(out.Result, &res); err != nil {
		t.Fatalf("tools/call result: %v", err)
	}
	if res.IsError || len(res.Content) != 1 || res.Content[0].Type != "text" {
		t.Fatalf("tools/call result = %+v", res)
	}
	if !strings.Contains(res.Content[0].Text, `"example"`) {
		t.Fatalf("tool output does not carry the backend data: %s", res.Content[0].Text)
	}
	if len(b.calls) != 1 || b.calls[0] != "list_tasks" {
		t.Fatalf("backend calls = %v", b.calls)
	}
}

func TestToolsCallPassesArgumentsAndDefaultsLimit(t *testing.T) {
	b := &fakeBackend{}
	h := testHandler(t, b, map[Scope]bool{ScopeRead: true})
	rec := post(t, h, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"list_task_findings","arguments":{"task_id":"42"}}}`, true)
	out := decodeReply(t, rec)
	if out.Error != nil {
		t.Fatalf("tools/call error: %+v", out.Error)
	}
	if len(b.calls) != 1 || b.calls[0] != "list_task_findings:42" {
		t.Fatalf("backend calls = %v", b.calls)
	}
	if b.lastLimit != 50 {
		t.Fatalf("default limit = %d, want 50", b.lastLimit)
	}
}

func TestUnknownToolIsAnInvalidParamsError(t *testing.T) {
	h := testHandler(t, &fakeBackend{}, map[Scope]bool{ScopeRead: true})
	rec := post(t, h, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"drop_database","arguments":{}}}`, true)
	out := decodeReply(t, rec)
	if out.Error == nil || out.Error.Code != codeInvalidParams {
		t.Fatalf("unknown tool reply = %+v, want invalid params", out)
	}
}

func TestToolFailureIsReportedInsideTheResult(t *testing.T) {
	h := testHandler(t, &fakeBackend{err: errors.New("backend down")}, map[Scope]bool{ScopeRead: true})
	rec := post(t, h, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"list_tasks","arguments":{}}}`, true)
	out := decodeReply(t, rec)
	if out.Error != nil {
		t.Fatalf("a tool failure must be a result with isError, not a protocol error: %+v", out.Error)
	}
	var res callResult
	if err := json.Unmarshal(out.Result, &res); err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Content[0].Text, "backend down") {
		t.Fatalf("tool failure result = %+v", res)
	}
}

func TestMissingScopeIsDeniedWithoutCallingTheBackend(t *testing.T) {
	b := &fakeBackend{}
	h := testHandler(t, b, map[Scope]bool{})
	rec := post(t, h, `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"list_tasks","arguments":{}}}`, true)
	out := decodeReply(t, rec)
	var res callResult
	if err := json.Unmarshal(out.Result, &res); err != nil {
		t.Fatalf("reply: %v", err)
	}
	if !res.IsError {
		t.Fatalf("a token without the read scope could call a read tool: %+v", res)
	}
	if len(b.calls) != 0 {
		t.Fatalf("backend was called despite the missing scope: %v", b.calls)
	}
}

func TestUnauthenticatedRequestIsRejected(t *testing.T) {
	h := testHandler(t, &fakeBackend{}, map[Scope]bool{ScopeRead: true})
	rec := post(t, h, `{"jsonrpc":"2.0","id":9,"method":"tools/list"}`, false)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated request = %d, want 401", rec.Code)
	}
}

func TestMalformedJSONIsAParseError(t *testing.T) {
	h := testHandler(t, &fakeBackend{}, map[Scope]bool{ScopeRead: true})
	rec := post(t, h, `{"jsonrpc":`, true)
	out := decodeReply(t, rec)
	if out.Error == nil || out.Error.Code != codeParseError {
		t.Fatalf("malformed JSON reply = %+v, want parse error", out)
	}
}

func TestWrongJSONRPCVersionIsInvalidRequest(t *testing.T) {
	h := testHandler(t, &fakeBackend{}, map[Scope]bool{ScopeRead: true})
	rec := post(t, h, `{"jsonrpc":"1.0","id":10,"method":"ping"}`, true)
	out := decodeReply(t, rec)
	if out.Error == nil || out.Error.Code != codeInvalidRequest {
		t.Fatalf("wrong version reply = %+v, want invalid request", out)
	}
}

func TestNonPostIsRejected(t *testing.T) {
	h := testHandler(t, &fakeBackend{}, map[Scope]bool{ScopeRead: true})
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /mcp = %d, want 405", rec.Code)
	}
}

func TestUnknownMethodIsMethodNotFound(t *testing.T) {
	h := testHandler(t, &fakeBackend{}, map[Scope]bool{ScopeRead: true})
	rec := post(t, h, `{"jsonrpc":"2.0","id":11,"method":"resources/list"}`, true)
	out := decodeReply(t, rec)
	if out.Error == nil || out.Error.Code != codeMethodNotFound {
		t.Fatalf("unknown method reply = %+v, want method not found", out)
	}
}

// --- task-control tools ---

func TestToolsListIsFilteredByScope(t *testing.T) {
	readOnly := testHandler(t, &fakeBackend{}, map[Scope]bool{ScopeRead: true})
	rec := post(t, readOnly, `{"jsonrpc":"2.0","id":20,"method":"tools/list"}`, true)
	out := decodeReply(t, rec)
	var res struct {
		Tools []toolDefinition `json:"tools"`
	}
	if err := json.Unmarshal(out.Result, &res); err != nil {
		t.Fatal(err)
	}
	for _, tl := range res.Tools {
		if tl.Name == "pause_task" || tl.Name == "resume_task" || tl.Name == "add_task_hint" {
			t.Errorf("a read-only token was offered task-control tool %q", tl.Name)
		}
	}

	full := testHandler(t, &fakeBackend{}, map[Scope]bool{ScopeRead: true, ScopeTaskControl: true})
	rec = post(t, full, `{"jsonrpc":"2.0","id":21,"method":"tools/list"}`, true)
	out = decodeReply(t, rec)
	res.Tools = nil
	if err := json.Unmarshal(out.Result, &res); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, tl := range res.Tools {
		seen[tl.Name] = true
	}
	for _, want := range []string{"pause_task", "resume_task", "add_task_hint"} {
		if !seen[want] {
			t.Errorf("task-control token is missing tool %q", want)
		}
	}
}

func TestTaskControlToolRequiresItsScope(t *testing.T) {
	b := &fakeBackend{}
	h := testHandler(t, b, map[Scope]bool{ScopeRead: true})
	rec := post(t, h, `{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"pause_task","arguments":{"task_id":"7"}}}`, true)
	var res callResult
	if err := json.Unmarshal(decodeReply(t, rec).Result, &res); err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("a read-only token could pause a task: %+v", res)
	}
	if len(b.calls) != 0 {
		t.Fatalf("backend was called without the task_control scope: %v", b.calls)
	}
}

func TestPauseTaskPassesTheTaskID(t *testing.T) {
	b := &fakeBackend{}
	h := testHandler(t, b, map[Scope]bool{ScopeRead: true, ScopeTaskControl: true})
	rec := post(t, h, `{"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"pause_task","arguments":{"task_id":"7"}}}`, true)
	var res callResult
	if err := json.Unmarshal(decodeReply(t, rec).Result, &res); err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("pause_task failed: %s", res.Content[0].Text)
	}
	if len(b.calls) != 1 || b.calls[0] != "pause_task:7" {
		t.Fatalf("backend calls = %v", b.calls)
	}
}

func TestAddTaskHintRequiresText(t *testing.T) {
	b := &fakeBackend{}
	h := testHandler(t, b, map[Scope]bool{ScopeRead: true, ScopeTaskControl: true})
	rec := post(t, h, `{"jsonrpc":"2.0","id":24,"method":"tools/call","params":{"name":"add_task_hint","arguments":{"task_id":"7"}}}`, true)
	var res callResult
	if err := json.Unmarshal(decodeReply(t, rec).Result, &res); err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("add_task_hint without text succeeded: %+v", res)
	}
	if len(b.calls) != 0 {
		t.Fatalf("backend was called for an invalid hint: %v", b.calls)
	}
}

// --- task creation ---

func TestToolsListOffersSpawnOnlyWithTaskCreate(t *testing.T) {
	read := testHandler(t, &fakeBackend{}, map[Scope]bool{ScopeRead: true})
	var res struct {
		Tools []toolDefinition `json:"tools"`
	}
	if err := json.Unmarshal(decodeReply(t, post(t, read, `{"jsonrpc":"2.0","id":30,"method":"tools/list"}`, true)).Result, &res); err != nil {
		t.Fatal(err)
	}
	for _, tl := range res.Tools {
		if tl.Name == "spawn_task" {
			t.Fatal("a read-only token was offered spawn_task")
		}
	}

	creator := testHandler(t, &fakeBackend{}, map[Scope]bool{ScopeRead: true, ScopeTaskCreate: true})
	res.Tools = nil
	if err := json.Unmarshal(decodeReply(t, post(t, creator, `{"jsonrpc":"2.0","id":31,"method":"tools/list"}`, true)).Result, &res); err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, tl := range res.Tools {
		seen = seen || tl.Name == "spawn_task"
	}
	if !seen {
		t.Fatal("a task_create token does not see spawn_task")
	}
}

func TestSpawnTaskRequiresItsScope(t *testing.T) {
	b := &fakeBackend{}
	h := testHandler(t, b, map[Scope]bool{ScopeRead: true})
	var res callResult
	if err := json.Unmarshal(decodeReply(t, post(t, h,
		`{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"spawn_task","arguments":{"description":"x","goal":"y"}}}`, true)).Result, &res); err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("a read-only token spawned a task: %+v", res)
	}
	if len(b.calls) != 0 {
		t.Fatalf("backend called without the task_create scope: %v", b.calls)
	}
}

func TestSpawnTaskPassesTheRequest(t *testing.T) {
	b := &fakeBackend{}
	h := testHandler(t, b, map[Scope]bool{ScopeTaskCreate: true})
	var res callResult
	if err := json.Unmarshal(decodeReply(t, post(t, h,
		`{"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"spawn_task","arguments":{"description":"audit example.test","goal":"find idor","name":"example audit"}}}`, true)).Result, &res); err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("spawn_task failed: %s", res.Content[0].Text)
	}
	if len(b.calls) != 1 || b.calls[0] != "spawn_task:audit example.test:find idor:example audit" {
		t.Fatalf("backend calls = %v", b.calls)
	}
	if !strings.Contains(res.Content[0].Text, `"id": "55"`) && !strings.Contains(res.Content[0].Text, `"id":"55"`) {
		t.Fatalf("result does not carry the spawned task id:\n%s", res.Content[0].Text)
	}
}

func TestSpawnTaskRequiresDescriptionAndGoal(t *testing.T) {
	b := &fakeBackend{}
	h := testHandler(t, b, map[Scope]bool{ScopeTaskCreate: true})
	for _, args := range []string{`{"goal":"y"}`, `{"description":"x"}`, `{}`} {
		var res callResult
		if err := json.Unmarshal(decodeReply(t, post(t, h,
			`{"jsonrpc":"2.0","id":34,"method":"tools/call","params":{"name":"spawn_task","arguments":`+args+`}}`, true)).Result, &res); err != nil {
			t.Fatal(err)
		}
		if !res.IsError {
			t.Fatalf("spawn_task accepted incomplete arguments %s", args)
		}
	}
	if len(b.calls) != 0 {
		t.Fatalf("backend called for invalid arguments: %v", b.calls)
	}
}
