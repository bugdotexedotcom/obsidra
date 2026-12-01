package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	pgdb "obsidra/db"
	"obsidra/ingest"
	"obsidra/jsanalysis"
)

// The built-in js_pipeline host tool: one synchronous owner for the whole
// JavaScript workflow of the current RunInfo task. It exports newly captured
// JavaScript bodies from recorded traffic into the task's protected root (or
// re-analyzes files already registered for that task), persists versioned
// analysis records through the JS store, and promotes only endpoints whose
// HTTP verb the body itself evidences. Inputs are never arbitrary filesystem
// reads — traffic selection goes through the traffic exporter and manifest
// selection only accepts this task's own registered files, with every
// protected pointer revalidated before it is read. Public results carry file
// and record pointers, candidate counts, typed non-promotions and warnings;
// raw JavaScript bodies and secret values never leave the pipeline.

const jsPipelineToolName = "js_pipeline"

// jsPipelineMaxBodyBytes bounds one analyzed body read so a synchronous run
// cannot be blown up by a tampered or pathological protected file.
const jsPipelineMaxBodyBytes = 16 << 20

// jsPipelineDefaultLimit and jsPipelineMaxLimit bound the traffic export.
const (
	jsPipelineDefaultLimit = 100
	// jsPipelineRunMaxFiles bounds one source=run selection.
	jsPipelineRunMaxFiles = 200
	jsPipelineMaxLimit    = 1000
)

// jsProtectedSHAName is the only file name shape the protected task root
// holds: the body's own SHA-256 plus the .js suffix.
var jsProtectedSHAName = regexp.MustCompile(`^[0-9a-f]{64}\.js$`)

// jsTools builds the synchronous JavaScript pipeline host tools.
func (s *Server) jsTools() []actool.CoreTool {
	return []actool.CoreTool{s.toolJSPipeline()}
}

// protectedJSDir returns the task's protected JavaScript root. The traffic
// exporter creates and hardens this layout itself; the pipeline only ever
// selects it from the current run's task id.
func (s *Server) protectedJSDir(taskID int64) string {
	return filepath.Join(s.m.dir, "data", "protected", "tasks", strconv.FormatInt(taskID, 10), "js")
}

// jsPipelineFileOut is the public per-file summary: durable pointers, counts
// and warnings. No body content and no secret value ever appears here.
type jsPipelineFileOut struct {
	ID           int64                   `json:"id"`
	URL          string                  `json:"url"`
	SHA256       string                  `json:"sha256"`
	Bytes        int64                   `json:"bytes"`
	Status       int                     `json:"status"`
	RecordID     int64                   `json:"record_id"`
	RecordStatus string                  `json:"record_status"`
	Counts       map[string]int          `json:"counts"`
	Promoted     []int64                 `json:"promoted"`
	Unpromoted   []jsanalysis.Unpromoted `json:"unpromoted"`
	Warnings     []string                `json:"warnings,omitempty"`
}

// jsPipelineRunOut is the whole run's public result.
type jsPipelineRunOut struct {
	TaskID   int64               `json:"task_id"`
	Source   string              `json:"source"`
	Exported int                 `json:"exported,omitempty"`
	Selected int                 `json:"selected,omitempty"`
	Analyzed int                 `json:"analyzed"`
	Failed   int                 `json:"failed"`
	Files    []jsPipelineFileOut `json:"files"`
	Totals   map[string]int      `json:"totals"`
	Warnings []string            `json:"warnings,omitempty"`
}

func newJSPipelineRun(taskID int64, source string) jsPipelineRunOut {
	return jsPipelineRunOut{
		TaskID:   taskID,
		Source:   source,
		Files:    []jsPipelineFileOut{},
		Totals:   map[string]int{"files": 0, "candidates": 0, "chunks": 0, "secrets": 0, "sinks": 0, "promoted": 0, "unpromoted": 0},
		Warnings: []string{},
	}
}

func newJSPipelineFile(file pgdb.JSFile) jsPipelineFileOut {
	return jsPipelineFileOut{
		ID:         file.ID,
		URL:        file.URL,
		SHA256:     file.SHA256,
		Bytes:      file.Bytes,
		Status:     file.Status,
		Counts:     map[string]int{"candidates": 0, "chunks": 0, "secrets": 0, "sinks": 0},
		Promoted:   []int64{},
		Unpromoted: []jsanalysis.Unpromoted{},
	}
}

// jsCountField coerces one persisted count (JSONB numbers decode as float64)
// into an int without ever fabricating a value.
func jsCountField(counts map[string]any, key string) int {
	switch value := counts[key].(type) {
	case int:
		return value
	case int64:
		return int(value)
	case float64:
		return int(value)
	default:
		return 0
	}
}

func jsRecordCounts(record pgdb.JSAnalysisRecord) map[string]int {
	counts := map[string]int{"candidates": 0, "chunks": 0, "secrets": 0, "sinks": 0}
	for _, key := range []string{"candidates", "chunks", "secrets", "sinks"} {
		counts[key] = jsCountField(record.Counts, key)
	}
	return counts
}

// analyzeJSFile runs analyze -> persist -> promote for one registered file.
// The returned entry always carries the durable pointers that exist; the
// returned error explains what stopped the file short of full coverage.
func (s *Server) analyzeJSFile(ctx context.Context, taskID int64, runInfo agent.RunInfo, file pgdb.JSFile) (jsPipelineFileOut, error) {
	out := newJSPipelineFile(file)
	body, err := s.readProtectedJSBody(taskID, file.Path)
	if err != nil {
		return out, fmt.Errorf("JavaScript file %d could not be read from protected storage: %v.", file.ID, err)
	}
	result, analyzeErr := jsanalysis.Analyze(file, body, jsanalysis.Options{
		BaseURL:   file.URL,
		Workspace: s.protectedJSDir(taskID),
	})
	// A failed analysis is still persisted as an honest failed record; the
	// pipeline reports it instead of pretending the file was never seen.
	record, putErr := s.m.PG().JavaScript().PutRecord(result.Analysis)
	if putErr != nil {
		return out, fmt.Errorf("The analysis record for JavaScript file %d could not be persisted: %v.", file.ID, putErr)
	}
	out.RecordID = record.ID
	out.RecordStatus = record.Status
	out.Counts = jsRecordCounts(record)
	out.Warnings = append(out.Warnings, result.Warnings...)
	if analyzeErr != nil {
		return out, fmt.Errorf("JavaScript file %d failed analysis: %v.", file.ID, analyzeErr)
	}
	promotion, promoteErr := jsanalysis.PromoteCandidates(ctx, s.m.PG().Recon(), result, ingest.Request{
		Store:     s.m.Assets(),
		TaskID:    taskID,
		OwnerNode: runInfo.IntentID,
		Worker:    "agent",
		// A host extracted from a captured bundle is evidence, not a target the
		// operator authorised: promoting it must not widen the task's scope.
		NoAutoScope: true,
		Anchor: func(assetID int64) error {
			return s.m.PG().Exploration(runInfo.ExplorationID).Anchor(runInfo.IntentID, assetID)
		},
	})
	for _, promoted := range promotion.Results {
		out.Promoted = append(out.Promoted, promoted.ID)
	}
	out.Unpromoted = promotion.Unpromoted
	out.Warnings = append(out.Warnings, promotion.Warnings...)
	if promoteErr != nil {
		return out, fmt.Errorf("The endpoint promotion for JavaScript file %d failed: %v.", file.ID, promoteErr)
	}
	return out, nil
}

// runJSPipelineFiles processes already-selected files into the run summary.
func (s *Server) runJSPipelineFiles(ctx context.Context, runInfo agent.RunInfo, files []pgdb.JSFile, run *jsPipelineRunOut) {
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			run.Warnings = append(run.Warnings, fmt.Sprintf("The JavaScript pipeline was cancelled while processing file %d: %v.", file.ID, err))
			return
		}
		entry, err := s.analyzeJSFile(ctx, runInfo.TaskID, runInfo, file)
		if err != nil {
			run.Failed++
			run.Warnings = append(run.Warnings, err.Error())
			continue
		}
		run.Analyzed++
		run.Files = append(run.Files, entry)
		run.Totals["files"]++
		for key, value := range entry.Counts {
			run.Totals[key] += value
		}
		run.Totals["promoted"] += len(entry.Promoted)
		run.Totals["unpromoted"] += len(entry.Unpromoted)
	}
}

// toolJSPipeline builds the synchronous pipeline host tool.
func (s *Server) toolJSPipeline() actool.CoreTool {
	return wrTool(jsPipelineToolName,
		"Analyze the current task's captured JavaScript in one synchronous pass: export new bodies from recorded traffic into the task's protected storage (source=traffic, the default) or re-analyze files already registered for this task (source=manifest with file ids), persist versioned analysis records, and promote only endpoints whose HTTP verb the body itself evidences - every other hosted route stays a recon observation. Returns public file and record pointers with candidate counts and warnings; never returns JavaScript bodies or secret values.",
		objSchema(map[string]any{
			"source": map[string]any{"type": "string", "enum": []string{"traffic", "manifest", "run"}, "default": "traffic", "description": "input selection: traffic exports newly captured JavaScript into the task's protected root; manifest re-analyzes js_files already registered for this task; run analyzes .js files you downloaded into this intent's working directory (pass paths)"},
			"paths":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "source=run only: paths relative to the intent working directory (the .js files you saved), at most 200"},
			"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "default": 100, "description": "maximum traffic files to export (source=traffic only)"},
			"files":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "js_files ids registered for the current task, as returned by a previous run (source=manifest only)"},
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var args struct {
				Source string   `json:"source"`
				Limit  int      `json:"limit"`
				Files  []int64  `json:"files"`
				Paths  []string `json:"paths"`
			}
			if err := json.Unmarshal(input, &args); err != nil {
				return actool.Errorf("invalid js_pipeline input"), nil
			}
			source := strings.TrimSpace(args.Source)
			if source == "" {
				source = "traffic"
			}
			if source != "traffic" && source != "manifest" && source != "run" {
				return actool.Errorf("js_pipeline source must be traffic, manifest or run"), nil
			}
			if s == nil || s.m == nil || s.m.PG() == nil {
				return actool.Errorf("js_pipeline storage is unavailable"), nil
			}
			runInfo := agent.RunInfoFrom(ctx)
			if runInfo.TaskID <= 0 {
				return actool.Errorf("js_pipeline requires a task context, so it can only run from a task run"), nil
			}
			run := newJSPipelineRun(runInfo.TaskID, source)

			switch source {
			case "traffic":
				tr := s.m.Traffic()
				if tr == nil {
					return actool.Errorf("js_pipeline needs recorded traffic, but the traffic recording store is unavailable"), nil
				}
				limit := args.Limit
				if limit <= 0 {
					limit = jsPipelineDefaultLimit
				}
				if limit > jsPipelineMaxLimit {
					limit = jsPipelineMaxLimit
				}
				// Scope the export to THIS task's world: hosts in the declared task scope
				// plus a capture-time floor at task creation. The recorder is shared, so an
				// unscoped scan pulls other tasks' JavaScript — and after a lab restart it
				// pulls the PREVIOUS task's poisoned responses on the same hostname.
				var hostSuffixes []string
				var sinceTS int64
				if runInfo.TaskID > 0 {
					if as := s.m.Assets(); as != nil {
						if scopes, serr := as.ListTaskScope(runInfo.TaskID); serr == nil {
							for _, sc := range scopes {
								d := strings.TrimSpace(sc.Domain)
								if d == "" {
									d = strings.TrimSpace(sc.Value)
								}
								d = strings.TrimPrefix(d, "*.")
								if d != "" && !strings.ContainsAny(d, "/%_*") {
									hostSuffixes = append(hostSuffixes, d)
								}
							}
						}
					}
					if trow, ok := s.m.Task(strconv.FormatInt(runInfo.TaskID, 10)); ok && trow != nil && trow.CreatedAt > 0 {
						sinceTS = trow.CreatedAt
					}
				}
				records, err := tr.ExportJavaScriptScoped(ctx, limit, s.protectedJSDir(runInfo.TaskID), hostSuffixes, sinceTS)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				run.Exported = len(records)
				if len(records) == 0 {
					run.Warnings = append(run.Warnings, "No captured JavaScript was found in recorded traffic, so there was nothing to analyze.")
				}
				store := s.m.PG().JavaScript()
				for _, record := range records {
					if err := ctx.Err(); err != nil {
						run.Warnings = append(run.Warnings, fmt.Sprintf("The JavaScript pipeline was cancelled while exporting: %v.", err))
						break
					}
					capturedAt := time.Time{}
					if record.TS > 0 {
						capturedAt = time.Unix(record.TS, 0).UTC()
					}
					file, err := store.PutFile(pgdb.JSFile{
						TaskID:      &runInfo.TaskID,
						URL:         record.URL,
						ContentType: record.ContentType,
						SHA256:      record.SHA256,
						Path:        record.Path,
						Bytes:       record.Bytes,
						Status:      record.Status,
						Metadata:    map[string]any{"source_exchange": record.ID},
						CapturedAt:  capturedAt,
					})
					if err != nil {
						run.Failed++
						run.Warnings = append(run.Warnings, fmt.Sprintf("The JavaScript capture from %q could not be registered: %v.", record.URL, err))
						continue
					}
					files := []pgdb.JSFile{file}
					s.runJSPipelineFiles(ctx, runInfo, files, &run)
				}
			case "run":
				if runInfo.IntentID <= 0 {
					return actool.Errorf("js_pipeline source=run needs a worker intent run: planner and chat runs have no intent working directory"), nil
				}
				if len(args.Paths) == 0 {
					return actool.Errorf("js_pipeline source=run needs paths: the .js files you downloaded into the intent working directory"), nil
				}
				runDir := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(runInfo.TaskID, 10), "i"+strconv.FormatInt(runInfo.IntentID, 10))
				files, warnings, err := collectRunJSFiles(runInfo.TaskID, runDir, s.protectedJSDir(runInfo.TaskID), args.Paths)
				run.Warnings = append(run.Warnings, warnings...)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				run.Selected = len(files)
				if len(files) == 0 {
					return actool.Errorf("js_pipeline found no analyzable JavaScript in the run selection: pass paths relative to the intent working directory"), nil
				}
				store := s.m.PG().JavaScript()
				for _, candidate := range files {
					if err := ctx.Err(); err != nil {
						run.Warnings = append(run.Warnings, fmt.Sprintf("The JavaScript pipeline was cancelled while processing the run selection: %v.", err))
						break
					}
					file, err := store.PutFile(candidate)
					if err != nil {
						run.Failed++
						run.Warnings = append(run.Warnings, fmt.Sprintf("The run-selected JavaScript %q could not be registered: %v.", candidate.URL, err))
						continue
					}
					s.runJSPipelineFiles(ctx, runInfo, []pgdb.JSFile{file}, &run)
				}
			case "manifest":
				if len(args.Files) == 0 {
					return actool.Errorf("js_pipeline manifest selection is empty; pass the file ids returned by a previous run"), nil
				}
				registered, err := s.m.PG().JavaScript().Files(&runInfo.TaskID)
				if err != nil {
					return actool.Errorf("the task's registered JavaScript files could not be listed"), nil
				}
				byID := make(map[int64]pgdb.JSFile, len(registered))
				for _, file := range registered {
					byID[file.ID] = file
				}
				selected := make([]pgdb.JSFile, 0, len(args.Files))
				seen := map[int64]bool{}
				for _, id := range args.Files {
					if id <= 0 || seen[id] {
						if id <= 0 {
							run.Warnings = append(run.Warnings, "A requested JavaScript file id was not a positive number, so it was skipped.")
						}
						continue
					}
					seen[id] = true
					file, known := byID[id]
					if !known {
						run.Warnings = append(run.Warnings, fmt.Sprintf("JavaScript file %d is not registered for this task, so it was skipped.", id))
						continue
					}
					selected = append(selected, file)
				}
				run.Selected = len(selected)
				if len(selected) == 0 {
					return actool.Errorf("none of the requested JavaScript files are registered for this task, so nothing was analyzed"), nil
				}
				s.runJSPipelineFiles(ctx, runInfo, selected, &run)
			}
			return jsonResult(run)
		})
}

// collectRunJSFiles reads JavaScript a worker downloaded into its intent working
// directory (curl bodies never reach the recording proxy). Paths are relative to
// runDir; absolute paths, escapes, symlinks, non-JS extensions and oversized files
// are rejected with a warning. Accepted bodies are copied content-addressed into
// the task's protected JS root and returned ready for analysis.
func collectRunJSFiles(taskID int64, runDir, protectedDir string, paths []string) ([]pgdb.JSFile, []string, error) {
	runDir = filepath.Clean(runDir)
	root, err := filepath.Abs(runDir)
	if err != nil {
		return nil, nil, fmt.Errorf("the intent working directory could not be resolved")
	}
	if err := os.MkdirAll(protectedDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("the protected JavaScript directory could not be created: %w", err)
	}
	var files []pgdb.JSFile
	var warnings []string
	seen := map[string]bool{}
	for _, rel := range paths {
		if len(files) >= jsPipelineRunMaxFiles {
			warnings = append(warnings, "The run selection exceeded 200 files; the rest were skipped.")
			break
		}
		rel = strings.TrimSpace(rel)
		if rel == "" {
			warnings = append(warnings, "An empty JavaScript path was skipped.")
			continue
		}
		if filepath.IsAbs(rel) {
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q is absolute; only paths inside the intent working directory are accepted.", rel))
			continue
		}
		clean := filepath.Clean(rel)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q leaves the intent working directory and was skipped.", rel))
			continue
		}
		full := filepath.Join(root, clean)
		abs, err := filepath.Abs(full)
		if err != nil || (abs != root && !strings.HasPrefix(abs, root+string(filepath.Separator))) {
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q leaves the intent working directory and was skipped.", rel))
			continue
		}
		info, err := os.Lstat(abs)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q is not a regular file, so it was skipped.", rel))
			continue
		}
		switch strings.ToLower(filepath.Ext(clean)) {
		case ".js", ".mjs", ".cjs":
		default:
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q is not a .js/.mjs/.cjs file, so it was skipped.", rel))
			continue
		}
		if info.Size() <= 0 || info.Size() > jsPipelineMaxBodyBytes {
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q is empty or larger than the 16 MiB analysis limit, so it was skipped.", rel))
			continue
		}
		body, err := os.ReadFile(abs)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q could not be read, so it was skipped.", rel))
			continue
		}
		sum := sha256.Sum256(body)
		sha := hex.EncodeToString(sum[:])
		if seen[sha] {
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q duplicates an already-selected body and was skipped.", rel))
			continue
		}
		seen[sha] = true
		path := filepath.Join(protectedDir, sha+".js")
		if err := os.WriteFile(path, body, 0o600); err != nil {
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q could not be stored for analysis.", rel))
			continue
		}
		task := taskID
		files = append(files, pgdb.JSFile{
			TaskID:      &task,
			URL:         "file://" + filepath.ToSlash(clean),
			ContentType: "application/javascript",
			SHA256:      sha,
			Path:        path,
			Bytes:       int64(len(body)),
			Status:      200,
			Metadata:    map[string]any{"source": "run_dir", "path": filepath.ToSlash(clean)},
			CapturedAt:  time.Now().UTC(),
		})
	}
	return files, warnings, nil
}

// trustedDirectoryChain verifies every component of the task's protected
// JavaScript root below the manager data root (data/protected/tasks/<id>/js)
// is a real directory and not a symlink — exactly the components the traffic
// exporter hardened when it created the layout. Ancestors above the data root
// belong to the instance's own directory layout and are not part of the
// pointer's trust boundary.
func (s *Server) trustedDirectoryChain(dir string) error {
	anchor := filepath.Clean(s.m.dir)
	base := filepath.Clean(dir)
	rel, err := filepath.Rel(anchor, base)
	if err != nil || rel == "" || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return errors.New("the task's protected JavaScript directory is not inside the data root, so the body was not read")
	}
	current := anchor
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return errors.New("the task's protected JavaScript directory could not be inspected, so the body was not read")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("the task's protected JavaScript directory contains a symlink, so the body was not read")
		}
		if !info.IsDir() {
			return errors.New("the task's protected JavaScript directory is not a directory, so the body was not read")
		}
	}
	return nil
}

// readProtectedJSBody reads one registered JavaScript body for the task. The
// recorded pointer must name a SHA-addressed regular 0600 file directly inside
// the task's protected root; traversal, symlinks, foreign names and oversized
// bodies are rejected without reading a byte.
func (s *Server) readProtectedJSBody(taskID int64, path string) ([]byte, error) {
	dir := s.protectedJSDir(taskID)
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("the recorded JavaScript pointer is empty, so the body was not read")
	}
	clean := filepath.Clean(path)
	rel, err := filepath.Rel(dir, clean)
	if err != nil || rel == "" || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, errors.New("the recorded JavaScript pointer escapes the task's protected directory, so the body was not read")
	}
	if !jsProtectedSHAName.MatchString(rel) {
		return nil, errors.New("the recorded JavaScript pointer is not a SHA-addressed JavaScript file inside the task's protected directory, so the body was not read")
	}
	if err := s.trustedDirectoryChain(dir); err != nil {
		return nil, err
	}
	target := filepath.Join(dir, rel)
	info, err := os.Lstat(target)
	if err != nil {
		return nil, errors.New("the protected JavaScript file could not be inspected, so the body was not read")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("the protected JavaScript file is a symlink, so the body was not read")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("the protected JavaScript file is not a regular file, so the body was not read")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		return nil, errors.New("the protected JavaScript file has unsafe permissions, so the body was not read")
	}
	if info.Size() > jsPipelineMaxBodyBytes {
		return nil, errors.New("the protected JavaScript file exceeds the analysis size limit, so the body was not read")
	}
	body, err := os.ReadFile(target)
	if err != nil {
		return nil, errors.New("the protected JavaScript file could not be read, so it was not analyzed")
	}
	return body, nil
}

// seedJSTools keeps js_pipeline discoverable and deferred, bound to the worker
// by default so task runs can resolve it.
func (s *Server) seedJSTools() {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return
	}
	agents := json.RawMessage(`["worker"]`)
	for _, tool := range s.jsTools() {
		schema, _ := json.Marshal(tool.InputSchema())
		if err := s.m.PG().SeedTool(tool.Name(), tool.Description(), schema, agents); err != nil {
			continue
		}
		_, _ = s.m.PG().Exec(`UPDATE tools SET deferred=true WHERE key=$1 AND system=true`, tool.Name())
	}
	const flag = "js_pipeline_worker_binding_v1"
	if v, _, _ := s.m.PG().GetSetting(flag); v != "true" {
		if err := s.m.PG().AddAgentToToolBinding("worker", []string{jsPipelineToolName}); err == nil {
			_ = s.m.PG().SetSetting(flag, "true")
		}
	}
}
