// Package mcpserver implements the inbound Model Context Protocol endpoint: a
// stateless JSON-RPC bridge that lets an external agent (Claude Code, Cursor, any
// MCP client) read Obsidra's task and asset inventory.
//
// The transport is MCP's Streamable HTTP without SSE: one POST, one JSON
// response, no session state. The package is deliberately free of database and
// HTTP-server dependencies: the backend is an interface, and authentication is a
// callback, so the protocol is testable on its own.
package mcpserver

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// JSON-RPC 2.0 error codes.
const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternalError  = -32603
)

// protocolVersion is the MCP revision this server speaks. It is echoed back on
// initialize; clients that speak an older revision still get a usable answer
// because the tool-list and tool-call surfaces are unchanged across them.
const protocolVersion = "2025-06-18"

// request is one JSON-RPC call. ID is raw so a numeric or string id is echoed
// back byte for byte.
type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func (r request) isNotification() bool { return len(r.ID) == 0 }

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func errorResponse(id json.RawMessage, code int, msg string) response {
	return response{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}}
}

func resultResponse(id json.RawMessage, result any) response {
	return response{JSONRPC: "2.0", ID: id, Result: result}
}

// toolContent is one MCP content block (text or inline PNG image).
type toolContent struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
	Data     string `json:"data,omitempty"`
}

type callResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

func textResult(v any) (callResult, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return callResult{}, err
	}
	return callResult{Content: []toolContent{{Type: "text", Text: string(b)}}}, nil
}

func imageAndTextResult(png []byte, meta any) (callResult, error) {
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return callResult{}, err
	}
	return callResult{
		Content: []toolContent{
			{Type: "image", MimeType: "image/png", Data: base64.StdEncoding.EncodeToString(png)},
			{Type: "text", Text: string(b)},
		},
	}, nil
}

func errorResult(format string, args ...any) callResult {
	return callResult{
		Content: []toolContent{{Type: "text", Text: fmt.Sprintf(format, args...)}},
		IsError: true,
	}
}

// initializeResult is the MCP handshake answer.
type initializeResult struct {
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    map[string]any `json:"capabilities"`
	ServerInfo      serverInfo     `json:"serverInfo"`
}

type serverInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// toolDefinition is what tools/list returns and what tools/call resolves against.
type toolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}
