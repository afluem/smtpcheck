package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/ehloguild/smtpcheck"
)

var mcpProtocolVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

const (
	rpcParseError     = -32700
	rpcInvalidRequest = -32600
	rpcMethodNotFound = -32601
	rpcInvalidParams  = -32602
	mcpMaxMessage     = 4 << 20
	mcpMaxTimeout     = 120
)

const mcpInstructions = `smtpcheck inspects one SMTP server without sending mail. Call probe with a host:port target. In the result, read failure (stage, kind, hint) first, then tls.authenticated, then findings[].code; explain_code describes any code. Outbound port 25 is often blocked from laptops, CI runners and cloud networks, so a connect timeout on port 25 does not mean the server is down; probe submission ports (587, 465) to test from here.`

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type mcpServer struct {
	ctx context.Context
	out io.Writer

	writeMu sync.Mutex

	mu       sync.Mutex
	inflight map[string]context.CancelFunc
	wg       sync.WaitGroup
}

// serveMCP runs an MCP server over newline-delimited JSON-RPC on in and
// out until in ends or ctx is done. Probes run concurrently; a
// notifications/cancelled message stops the probe it names.
func serveMCP(ctx context.Context, in io.Reader, out io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &mcpServer{ctx: ctx, out: out, inflight: map[string]context.CancelFunc{}}
	defer s.wg.Wait()

	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), mcpMaxMessage)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var msg rpcMessage
		if err := json.Unmarshal(line, &msg); err != nil {
			s.reply(json.RawMessage("null"), nil, &rpcError{rpcParseError, "parse error: " + err.Error()})
			continue
		}
		s.handle(msg)
	}
	cancel()
	return sc.Err()
}

func (s *mcpServer) handle(msg rpcMessage) {
	isRequest := len(msg.ID) > 0 && string(msg.ID) != "null"
	switch {
	case msg.Method == "":
		return
	case !isRequest:
		s.notification(msg)
		return
	case msg.JSONRPC != "2.0":
		s.reply(msg.ID, nil, &rpcError{rpcInvalidRequest, `jsonrpc must be "2.0"`})
		return
	}
	switch msg.Method {
	case "initialize":
		s.reply(msg.ID, s.initialize(msg.Params), nil)
	case "ping":
		s.reply(msg.ID, struct{}{}, nil)
	case "tools/list":
		s.reply(msg.ID, map[string]any{"tools": mcpTools()}, nil)
	case "tools/call":
		s.toolsCall(msg)
	default:
		s.reply(msg.ID, nil, &rpcError{rpcMethodNotFound, "method not found: " + msg.Method})
	}
}

func (s *mcpServer) notification(msg rpcMessage) {
	if msg.Method != "notifications/cancelled" {
		return
	}
	var p struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	if json.Unmarshal(msg.Params, &p) != nil {
		return
	}
	s.mu.Lock()
	cancel := s.inflight[string(p.RequestID)]
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *mcpServer) initialize(params json.RawMessage) any {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(params, &p)
	version := mcpProtocolVersions[0]
	if slices.Contains(mcpProtocolVersions, p.ProtocolVersion) {
		version = p.ProtocolVersion
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo": map[string]any{
			"name":       "smtpcheck",
			"title":      "smtpcheck",
			"version":    smtpcheck.Version(),
			"websiteUrl": "https://ehloguild.github.io/smtpcheck/",
		},
		"instructions": mcpInstructions,
	}
}

func (s *mcpServer) toolsCall(msg rpcMessage) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(msg.Params, &p); err != nil {
		s.reply(msg.ID, nil, &rpcError{rpcInvalidParams, "invalid params: " + err.Error()})
		return
	}
	if len(p.Arguments) == 0 || string(p.Arguments) == "null" {
		p.Arguments = json.RawMessage("{}")
	}
	switch p.Name {
	case "explain_code":
		s.reply(msg.ID, explainCode(p.Arguments), nil)
	case "probe":
		ctx, cancel := context.WithCancel(s.ctx)
		key := string(msg.ID)
		s.mu.Lock()
		s.inflight[key] = cancel
		s.mu.Unlock()
		s.wg.Go(func() {
			defer func() {
				s.mu.Lock()
				delete(s.inflight, key)
				s.mu.Unlock()
				cancel()
			}()
			result, canceled := probeTool(ctx, p.Arguments)
			if canceled {
				return
			}
			s.reply(msg.ID, result, nil)
		})
	default:
		s.reply(msg.ID, nil, &rpcError{rpcInvalidParams, "unknown tool: " + p.Name})
	}
}

func (s *mcpServer) reply(id json.RawMessage, result any, rerr *rpcError) {
	b, err := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: id, Result: result, Error: rerr})
	if err != nil {
		b, _ = json.Marshal(rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{-32603, "internal error: " + err.Error()}})
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, _ = s.out.Write(append(b, '\n'))
}

func mcpTools() []any {
	return []any{
		map[string]any{
			"name":  "probe",
			"title": "Probe an SMTP server",
			"description": "Connect to one SMTP server given as host:port and walk the session up to the point where mail would be sent: " +
				"greeting, EHLO, STARTTLS or implicit TLS, EHLO again and QUIT. Returns the smtpcheck JSON report (schema_version 1): " +
				"every stage with its reply and duration, extensions before and after TLS, the TLS version and certificate checks, " +
				"findings, and on failure the stage, kind and a hint. Sends no mail and no credentials. A server that does not answer " +
				"or rejects the session is reported in the result, not as an error.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target": map[string]any{
						"type":        "string",
						"description": "host:port, for example smtp.example.com:587, or [2001:db8::25]:25 for an IPv6 address.",
					},
					"tls": map[string]any{
						"type":        "string",
						"enum":        []string{"auto", "starttls", "implicit", "none"},
						"description": "auto (the default) uses implicit TLS on port 465 and STARTTLS elsewhere.",
					},
					"timeout_seconds": map[string]any{
						"type":        "integer",
						"minimum":     1,
						"maximum":     mcpMaxTimeout,
						"description": "Overall limit for the probe, from DNS to QUIT. Default 30.",
					},
					"server_name": map[string]any{
						"type":        "string",
						"description": "Name for SNI and the certificate check, when the target is an IP address.",
					},
					"network": map[string]any{
						"type":        "string",
						"enum":        []string{"tcp", "tcp4", "tcp6"},
						"description": "tcp4 or tcp6 to force one address family. Default tcp, both.",
					},
				},
				"required":             []string{"target"},
				"additionalProperties": false,
			},
			"annotations": map[string]any{
				"title":           "Probe an SMTP server",
				"readOnlyHint":    true,
				"destructiveHint": false,
				"idempotentHint":  true,
				"openWorldHint":   true,
			},
		},
		map[string]any{
			"name":  "explain_code",
			"title": "Explain a smtpcheck code",
			"description": "Explain a finding code (such as certificate_expired) or a failure kind (such as timeout) from a smtpcheck report: " +
				"what it means, what to check, and its documentation page.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"code": map[string]any{
						"type":        "string",
						"description": "A findings[].code or failure.kind value from a report.",
					},
				},
				"required":             []string{"code"},
				"additionalProperties": false,
			},
			"annotations": map[string]any{
				"title":           "Explain a smtpcheck code",
				"readOnlyHint":    true,
				"destructiveHint": false,
				"idempotentHint":  true,
				"openWorldHint":   false,
			},
		},
	}
}

func toolResult(structured any, isError bool) map[string]any {
	text, _ := json.Marshal(structured)
	result := map[string]any{
		"content":           []any{map[string]any{"type": "text", "text": string(text)}},
		"structuredContent": structured,
	}
	if isError {
		result["isError"] = true
	}
	return result
}

func toolError(format string, args ...any) map[string]any {
	msg := fmt.Sprintf(format, args...)
	return map[string]any{
		"content": []any{map[string]any{"type": "text", "text": msg}},
		"isError": true,
	}
}

func probeTool(ctx context.Context, raw json.RawMessage) (result map[string]any, canceled bool) {
	var in struct {
		Target         string `json:"target"`
		TLS            string `json:"tls"`
		TimeoutSeconds int    `json:"timeout_seconds"`
		ServerName     string `json:"server_name"`
		Network        string `json:"network"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return toolError("invalid arguments: %v", err), false
	}
	if in.Target == "" {
		return toolError("target is required, for example smtp.example.com:587"), false
	}
	var p smtpcheck.Prober
	if in.TLS != "" {
		if err := p.TLS.UnmarshalText([]byte(in.TLS)); err != nil {
			return toolError("%v", err), false
		}
	}
	if in.TimeoutSeconds < 0 || in.TimeoutSeconds > mcpMaxTimeout {
		return toolError("timeout_seconds must be between 1 and %d", mcpMaxTimeout), false
	}
	p.Timeout = time.Duration(in.TimeoutSeconds) * time.Second
	p.ServerName = in.ServerName
	p.Network = in.Network
	report, err := p.Probe(ctx, in.Target)
	if report == nil {
		return toolError("%v", err), false
	}
	if err != nil && errors.Is(err, context.Canceled) && ctx.Err() != nil {
		return nil, true
	}
	return toolResult(report, false), false
}

func explainCode(raw json.RawMessage) map[string]any {
	var in struct {
		Code string `json:"code"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || in.Code == "" {
		return toolError("code is required, for example certificate_expired or timeout")
	}
	if title, meaning, check, ok := smtpcheck.FindingCode(in.Code).Explain(); ok {
		return toolResult(map[string]string{
			"code": in.Code, "kind": "finding", "title": title, "meaning": meaning, "check": check,
			"doc_url": smtpcheck.FindingCode(in.Code).DocURL(),
		}, false)
	}
	if meaning, check, ok := smtpcheck.FailureKind(in.Code).Explain(); ok {
		return toolResult(map[string]string{
			"code": in.Code, "kind": "failure", "meaning": meaning, "check": check,
			"doc_url": smtpcheck.FailureKind(in.Code).DocURL(),
		}, false)
	}
	return toolError("unknown code %q; every finding code and failure kind is listed at https://ehloguild.github.io/smtpcheck/docs/reference/", in.Code)
}
