package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"obsidra-sdk/agentcore"
	"obsidra-sdk/harness"
	"obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
	"obsidra/llmpool"
	"obsidra/netguard"
	"obsidra/uapool"
)

const (
	subprobeMaxConcurrent = 2
	subprobeMaxTotal      = 6
	subprobeDefaultMin    = 3
	subprobeMaxMin        = 4
	subprobeMaxOutputLen  = 2500
	subprobeMaxTurns      = 15
)

// SubprobeRunner executes one bounded fast-tier sub-chore and returns compact text.
type SubprobeRunner func(ctx context.Context, task string, maxDur time.Duration) (string, error)

// NewSubprobeTool constructs the bounded spawn_subprobe tool with default
// chain_lead limits (max 2 concurrent, max 6 total).
func NewSubprobeTool(runner SubprobeRunner) actool.CoreTool {
	return NewSubprobeToolWithLimits(runner, subprobeMaxConcurrent, subprobeMaxTotal)
}

// NewSubprobeToolWithLimits constructs the bounded spawn_subprobe tool with
// per-tier concurrency and total caps so both standard workers (1 concurrent,
// 3 total) and chain_lead/candidate_prereq workers (2 concurrent, 6 total) can
// offload noisy chores without polluting their main reasoning context.
func NewSubprobeToolWithLimits(runner SubprobeRunner, maxConcurrent, maxTotal int) actool.CoreTool {
	if maxConcurrent <= 0 {
		maxConcurrent = subprobeMaxConcurrent
	}
	if maxTotal <= 0 {
		maxTotal = subprobeMaxTotal
	}
	var (
		mu     sync.Mutex
		active int
		total  int
	)
	return readTool(
		"spawn_subprobe",
		fmt.Sprintf("Offload a noisy, bounded sub-chore (bundle mining, endpoint/param fuzzing, bypass matrix, or single-endpoint check) to a fast 1–4 minute sub-probe so raw command dumps do not pollute your main reasoning context. Hard caps: max %d concurrent, max %d total for this run. Returns a concise summary (<=2500 chars).", maxConcurrent, maxTotal),
		obj(map[string]any{
			"task":    str("concrete, self-contained sub-chore description (target URL/file + exact question to answer + expected compact output)"),
			"minutes": map[string]any{"type": "integer", "description": "timebox in minutes (1-4, default 3)"},
		}, "task"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Task    string `json:"task"`
				Minutes int    `json:"minutes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid spawn_subprobe input: " + err.Error()), nil
			}
			task := strings.TrimSpace(a.Task)
			if task == "" {
				return actool.Errorf("task is required"), nil
			}
			mins := a.Minutes
			if mins <= 0 {
				mins = subprobeDefaultMin
			}
			if mins > subprobeMaxMin {
				mins = subprobeMaxMin
			}
			maxDur := time.Duration(mins) * time.Minute

			mu.Lock()
			if total >= maxTotal {
				mu.Unlock()
				return actool.Errorf(fmt.Sprintf("subprobe total limit (%d) reached for this run; finish with existing evidence", maxTotal)), nil
			}
			if active >= maxConcurrent {
				mu.Unlock()
				return actool.Errorf(fmt.Sprintf("subprobe concurrent limit (%d) reached; wait for an in-flight subprobe to finish", maxConcurrent)), nil
			}
			active++
			total++
			seq := total
			mu.Unlock()
			defer func() {
				mu.Lock()
				active--
				mu.Unlock()
			}()

			if runner == nil {
				return actool.Errorf("subprobe runner is unavailable"), nil
			}
			subCtx, cancel := context.WithTimeout(llmpool.WithPreference(ctx, llmpool.PreferenceFast), maxDur)
			defer cancel()

			out, err := runner(subCtx, task, maxDur)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("subprobe #%d failed: %v", seq, err)), nil
			}
			out = strings.TrimSpace(out)
			if len(out) > subprobeMaxOutputLen {
				out = out[:subprobeMaxOutputLen] + "\n...(subprobe output truncated to keep chain_lead context clean)"
			}
			return actool.Text(fmt.Sprintf("[subprobe #%d result]\n%s", seq, out)), nil
		},
	)
}

// innerHooksProvider is optionally implemented by wrapper hooks (such as the
// engine's steerHooks) so a sub-probe can retain the underlying read-only/safety
// guard hooks without sharing the parent worker's drainSteer, writeGate, or
// probedNoWriteNudge state.
type innerHooksProvider interface {
	InnerHooks() harness.HookRunner
}

// buildSubprobeRunner wires a lightweight isolated agentcore session for a
// chain_lead worker's spawn_subprobe calls, sharing the parent worker's proxy,
// CA cert, sandbox, and read-only traffic/JS tools without sharing parent
// steerHooks/writeGate state.
func (w *Worker) buildSubprobeRunner(taskID int64, runDir string, hooks harness.HookRunner, baseTools []actool.CoreTool) SubprobeRunner {
	var seqMu sync.Mutex
	seq := 0
	return func(ctx context.Context, task string, maxDur time.Duration) (string, error) {
		seqMu.Lock()
		seq++
		subDir := filepath.Join(runDir, fmt.Sprintf("subprobe-%d", seq))
		seqMu.Unlock()
		PrepareTaskRunDir(w.workDir, taskID, subDir)

		// Give subprobes only safe execution/read tools (never let subprobes mutate
		// goals or recursively spawn subprobes).
		var subTools []actool.CoreTool
		for _, t := range baseTools {
			switch t.Name() {
			case "spawn_subprobe", "prove_goal", "goal_met", "add_intent", "report_finding", "update_finding_escalation":
				continue
			default:
				subTools = append(subTools, t)
			}
		}
		subTools = WrapSinglePageOutputBudget(subTools, filepath.Join(subDir, ".tool-spill"), DefaultSinglePageToolBytes)

		sysPrompt := "You are a fast, bounded sub-probe spawned by a chain_lead security operator. Execute ONLY the requested sub-chore within your timebox, using the recording proxy and authorized scope. Return a concise, factual summary (exact URLs, status codes, traffic IDs, discovered routes/tokens/bypasses, or exact negative evidence) under 2000 characters. Do not wander outside the sub-chore."
		opts := agentcore.Options{
			Provider:           w.prov,
			SystemPrompt:       []string{sysPrompt},
			Tools:              subTools,
			PermissionMode:     permission.ModeBypass,
			EnableWebFetch:     true,
			WebFetchProxy:      w.proxyAddr,
			WebFetchURLPolicy:  netguard.Policy,
			WebFetchUserAgents: suffixUserAgents(uapool.All(), w.uaSuffix),
			WebFetchProxies:    egressPool(w.egressProxies),
			WebFetchCACert:     w.proxyCACert,
			BashEnv:            withTaskSandbox(w.workDir, taskID, subDir, withUASuffix(proxyEnv(w.proxyAddr, w.proxyCACert), w.uaSuffix)),
			WorkingDir:         subDir,
			ToolOutputDir:      cmdOutDir(subDir),
			MaxTurns:           subprobeMaxTurns,
			MaxDuration:        maxDur,
			Compaction:         compactionConfig(32_000),
			NonStreaming:       w.nonStreaming(),
			MaxTokens:          w.maxTokens(),
		}
		if hp, ok := hooks.(innerHooksProvider); ok {
			if inner := hp.InnerHooks(); inner != nil {
				opts.Hooks = inner
			}
		}
		text, _, err := captureRun(ctx, opts, task, nil)
		return text, err
	}
}
