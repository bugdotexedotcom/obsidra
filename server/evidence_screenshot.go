package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	actool "obsidra-sdk/tool"
	"obsidra/db"
	"obsidra/evidence"
	"obsidra/mcpserver"
)

const (
	renderEvidenceScreenshotToolName = "render_evidence_screenshot"
	maxScreenshotReadBodyBytes       = 32 << 10
)

func parseScreenshotOptions(r *http.Request) evidence.ScreenshotOptions {
	q := r.URL.Query()
	width, _ := strconv.Atoi(strings.TrimSpace(q.Get("width")))
	redact := strings.EqualFold(strings.TrimSpace(q.Get("redact")), "true") || strings.TrimSpace(q.Get("redact")) == "1"
	var highlights []string
	for _, raw := range q["highlight"] {
		for _, part := range strings.Split(raw, ",") {
			if s := strings.TrimSpace(part); s != "" {
				highlights = append(highlights, s)
			}
		}
	}
	return evidence.NormalizeScreenshotOptions(evidence.ScreenshotOptions{
		Theme:      q.Get("theme"),
		Layout:     q.Get("layout"),
		Redact:     redact,
		Highlights: highlights,
		Width:      width,
	})
}

func safeScreenshotBodyText(raw []byte, total int64) string {
	if len(raw) == 0 {
		return ""
	}
	if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
		return fmt.Sprintf("[binary body, %d bytes]", total)
	}
	return string(raw)
}

func (s *Server) buildFindingBindingScreenshotInput(ctx context.Context, findingID, bindingID int64) (evidence.ScreenshotInput, int64, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return evidence.ScreenshotInput{}, 0, fmt.Errorf("database unavailable")
	}
	finding, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		return evidence.ScreenshotInput{}, 0, err
	}
	if finding == nil {
		return evidence.ScreenshotInput{}, 0, db.ErrFindingNotFound
	}
	// If bindingID <= 0, pick the first proof/verification binding, else first binding.
	if bindingID <= 0 {
		ft, err := s.m.pg.GetFindingTraffic(ctx, findingID)
		if err != nil {
			return evidence.ScreenshotInput{}, 0, err
		}
		if ft == nil || len(ft.Bindings) == 0 {
			return evidence.ScreenshotInput{}, 0, db.ErrEvidenceNotFound
		}
		bindingID = ft.Bindings[0].ID
		for _, b := range ft.Bindings {
			if b.Role == "proof" || b.Role == "verification" {
				bindingID = b.ID
				break
			}
		}
	}

	store := s.evidenceStore()
	var input evidence.ScreenshotInput
	err = store.WithBinding(ctx, findingID, bindingID, func(b db.FindingTrafficBinding) error {
		reqRaw, reqCut := readEvidenceBody(store, b.Snapshot, "request", maxScreenshotReadBodyBytes)
		respRaw, respCut := readEvidenceBody(store, b.Snapshot, "response", maxScreenshotReadBodyBytes)
		title := strings.TrimSpace(finding.Name)
		if title == "" {
			title = strings.TrimSpace(finding.Summary)
		}
		input = evidence.ScreenshotInput{
			Method:        b.Snapshot.Method,
			URL:           b.Snapshot.URL,
			Status:        b.Snapshot.Status,
			Role:          b.Role,
			Title:         title,
			Severity:      finding.Severity,
			Note:          b.Note,
			CapturedAt:    b.Snapshot.CapturedAt,
			ReqHead:       b.Snapshot.ReqHead,
			ReqBody:       safeScreenshotBodyText(reqRaw, b.Snapshot.ReqLen),
			RespHead:      b.Snapshot.RespHead,
			RespBody:      safeScreenshotBodyText(respRaw, b.Snapshot.RespLen),
			ReqTruncated:  reqCut,
			RespTruncated: respCut,
			ReqBytes:      b.Snapshot.ReqLen,
			RespBytes:     b.Snapshot.RespLen,
		}
		return nil
	})
	return input, bindingID, err
}

func splitRawHTTPMessage(raw string) (head, body string) {
	if i := strings.Index(raw, "\r\n\r\n"); i >= 0 {
		return raw[:i], raw[i+4:]
	}
	if i := strings.Index(raw, "\n\n"); i >= 0 {
		return raw[:i], raw[i+2:]
	}
	return raw, ""
}

func (s *Server) buildTrafficExchangeScreenshotInput(trafficID string) (evidence.ScreenshotInput, error) {
	if s == nil || s.m == nil {
		return evidence.ScreenshotInput{}, fmt.Errorf("server unavailable")
	}
	tr := s.m.Traffic()
	if tr == nil {
		return evidence.ScreenshotInput{}, fmt.Errorf("traffic capture store is unavailable")
	}
	trafficID = strings.TrimSpace(trafficID)
	if trafficID == "" {
		return evidence.ScreenshotInput{}, fmt.Errorf("traffic id is required")
	}
	reqRaw, respRaw, err := tr.Get(trafficID)
	if err != nil {
		return evidence.ScreenshotInput{}, err
	}
	reqHead, reqBody := splitRawHTTPMessage(reqRaw)
	respHead, respBody := splitRawHTTPMessage(respRaw)

	var method, rawURL string
	var status int
	var ts int64
	if trDB := tr.DB(); trDB != nil {
		_ = trDB.QueryRow(`SELECT COALESCE(method,''), COALESCE(url,''), COALESCE(status,0), COALESCE(ts,0) FROM exchanges WHERE id = ?`, trafficID).
			Scan(&method, &rawURL, &status, &ts)
	}
	if method == "" {
		if firstLine, _, _ := strings.Cut(reqHead, "\n"); firstLine != "" {
			if parts := strings.Fields(firstLine); len(parts) >= 2 {
				method = parts[0]
				if rawURL == "" {
					rawURL = parts[1]
				}
			}
		}
	}
	if status == 0 {
		if firstLine, _, _ := strings.Cut(respHead, "\n"); firstLine != "" {
			if parts := strings.Fields(firstLine); len(parts) >= 2 {
				status, _ = strconv.Atoi(parts[1])
			}
		}
	}
	return evidence.ScreenshotInput{
		Method:     method,
		URL:        rawURL,
		Status:     status,
		Title:      "Captured Exchange #" + trafficID,
		CapturedAt: ts,
		ReqHead:    reqHead,
		ReqBody:    reqBody,
		RespHead:   respHead,
		RespBody:   respBody,
		ReqBytes:   int64(len(reqBody)),
		RespBytes:  int64(len(respBody)),
	}, nil
}

// GET /api/exploration/findings/{id}/traffic/{binding_id}/screenshot
func (s *Server) getFindingTrafficScreenshot(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	bid, err := strconv.ParseInt(r.PathValue("binding_id"), 10, 64)
	if err != nil || bid <= 0 {
		writeErr(w, 400, "invalid binding id")
		return
	}
	input, _, err := s.buildFindingBindingScreenshotInput(r.Context(), id, bid)
	if err != nil {
		evidenceError(w, err)
		return
	}
	opts := parseScreenshotOptions(r)
	pngBytes, err := evidence.RenderEvidencePNG(r.Context(), input, opts)
	if err != nil {
		writeErr(w, 500, "screenshot render failed: "+err.Error())
		return
	}
	filename := fmt.Sprintf("finding-%d-evidence-%d.png", id, bid)
	writeScreenshotPNGResponse(w, r, pngBytes, filename)
}

// GET /api/traffic/exchange/screenshot?id=<exchange_id>
func (s *Server) getTrafficExchangeScreenshot(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, 400, "missing id")
		return
	}
	input, err := s.buildTrafficExchangeScreenshotInput(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	opts := parseScreenshotOptions(r)
	pngBytes, err := evidence.RenderEvidencePNG(r.Context(), input, opts)
	if err != nil {
		writeErr(w, 500, "screenshot render failed: "+err.Error())
		return
	}
	safeID := sanitizeScreenshotFileToken(id)
	filename := fmt.Sprintf("traffic-%s.png", safeID)
	writeScreenshotPNGResponse(w, r, pngBytes, filename)
}

func writeScreenshotPNGResponse(w http.ResponseWriter, r *http.Request, pngBytes []byte, filename string) {
	disp := "inline"
	if r.URL.Query().Get("download") == "1" || strings.EqualFold(r.URL.Query().Get("download"), "true") {
		disp = "attachment"
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Length", strconv.Itoa(len(pngBytes)))
	w.Header().Set("Content-Disposition", fmt.Sprintf("%s; filename=%q", disp, filename))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pngBytes)
}

func sanitizeScreenshotFileToken(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "exchange"
	}
	return b.String()
}

func (s *Server) renderAndPersistEvidenceScreenshot(ctx context.Context, req mcpserver.EvidenceScreenshotRequest) ([]byte, map[string]any, error) {
	opts := evidence.NormalizeScreenshotOptions(evidence.ScreenshotOptions{
		Theme:      req.Theme,
		Layout:     req.Layout,
		Redact:     req.Redact,
		Highlights: req.Highlights,
		Width:      req.Width,
	})
	var (
		input    evidence.ScreenshotInput
		err      error
		fileBase string
		apiURL   string
	)
	if req.FindingID > 0 {
		var resolvedBinding int64
		input, resolvedBinding, err = s.buildFindingBindingScreenshotInput(ctx, req.FindingID, req.BindingID)
		if err != nil {
			return nil, nil, err
		}
		fileBase = fmt.Sprintf("finding-%d-evidence-%d", req.FindingID, resolvedBinding)
		apiURL = fmt.Sprintf("/api/exploration/findings/%d/traffic/%d/screenshot", req.FindingID, resolvedBinding)
	} else {
		tid := strings.TrimSpace(req.TrafficID)
		if tid == "" {
			return nil, nil, fmt.Errorf("either finding_id or traffic_id is required")
		}
		input, err = s.buildTrafficExchangeScreenshotInput(tid)
		if err != nil {
			return nil, nil, err
		}
		fileBase = "traffic-" + sanitizeScreenshotFileToken(tid)
		apiURL = "/api/traffic/exchange/screenshot?id=" + tid
	}

	pngBytes, err := evidence.RenderEvidencePNG(ctx, input, opts)
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(pngBytes)
	shaHex := hex.EncodeToString(sum[:])

	savedPath := ""
	if s.m != nil && s.m.dir != "" {
		dir := filepath.Join(s.m.dir, "evidence", "screenshots")
		if err := os.MkdirAll(dir, 0o700); err == nil {
			dest := filepath.Join(dir, fmt.Sprintf("%s-%s.png", fileBase, shaHex[:12]))
			if err := os.WriteFile(dest, pngBytes, 0o600); err == nil {
				savedPath = dest
			}
		}
	}

	meta := map[string]any{
		"sha256":  shaHex,
		"bytes":   len(pngBytes),
		"theme":   opts.Theme,
		"layout":  opts.Layout,
		"redact":  opts.Redact,
		"api_url": apiURL,
		"path":    savedPath,
		"method":  input.Method,
		"url":     input.URL,
		"status":  input.Status,
	}
	return pngBytes, meta, nil
}

// toolRenderEvidenceScreenshot lets reporter/triager/auto/worker agents render
// Caido-style shareable PNG evidence screenshots of bound finding traffic or
// captured exchanges.
func (s *Server) toolRenderEvidenceScreenshot() actool.CoreTool {
	return roTool(renderEvidenceScreenshotToolName,
		"Render a Caido-style shareable 2x retina PNG evidence screenshot of a finding's bound HTTP traffic (finding_id + optional binding_id) or a raw captured exchange (traffic_id). Saves the PNG under evidence/screenshots/ and returns its path, SHA-256, and download URL.",
		objSchema(map[string]any{
			"finding_id": map[string]any{"type": "integer", "description": "Standalone finding ID (uses binding_id or defaults to the first proof binding)"},
			"binding_id": map[string]any{"type": "integer", "description": "Optional traffic binding ID on the finding (from get_finding_traffic)"},
			"traffic_id": strParam("Raw captured traffic exchange ID (alternative to finding_id)"),
			"theme":      map[string]any{"type": "string", "enum": []string{"dark", "light"}, "description": "Color theme (default dark)"},
			"layout":     map[string]any{"type": "string", "enum": []string{"split", "stacked"}, "description": "Side-by-side split or stacked panes (default split)"},
			"redact":     map[string]any{"type": "boolean", "description": "Mask Authorization, Cookie, Set-Cookie, and API-key header values (default false)"},
			"highlight":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Case-insensitive proof markers to highlight in amber inside headers and bodies"},
			"width":      map[string]any{"type": "integer", "minimum": 960, "maximum": 1920, "description": "Viewport width in px (default 1440)"},
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var req mcpserver.EvidenceScreenshotRequest
			if err := json.Unmarshal(input, &req); err != nil {
				return actool.Errorf("invalid render_evidence_screenshot input"), nil
			}
			if req.FindingID <= 0 && strings.TrimSpace(req.TrafficID) == "" {
				return actool.Errorf("either finding_id or traffic_id is required"), nil
			}
			_, meta, err := s.renderAndPersistEvidenceScreenshot(ctx, req)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(meta)
		})
}

func (b *mcpBackend) RenderEvidenceScreenshot(ctx context.Context, req mcpserver.EvidenceScreenshotRequest) ([]byte, map[string]any, error) {
	return b.s.renderAndPersistEvidenceScreenshot(ctx, req)
}
