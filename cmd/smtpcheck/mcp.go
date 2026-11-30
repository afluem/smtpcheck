package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ehloguild/smtpcheck"
)

var (
	mcpProtocolVersions = []string{"2025-11-25", "2025-06-18", "2024-11-05"}
	mcpModernVersions   = []string{"2026-07-28"}
)

const (
	rpcParseError     = -32700
	rpcInvalidRequest = -32600
	rpcMethodNotFound = -32601
	rpcInvalidParams  = -32602
	rpcInternalError  = -32603
	rpcUnsupportedVer = -32022
	mcpMaxMessage     = 4 << 20
	mcpMaxTimeout     = 120
	mcpMaxProbes      = 4
	mcpCacheTTLMillis = 3600000
)

const (
	metaProtocolVersion    = "io.modelcontextprotocol/protocolVersion"
	metaClientCapabilities = "io.modelcontextprotocol/clientCapabilities"
	metaServerInfo         = "io.modelcontextprotocol/serverInfo"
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
	Data    any    `json:"data,omitempty"`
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
	targets  map[string]bool
	wg       sync.WaitGroup
}

// serveMCP runs an MCP server over newline-delimited JSON-RPC on in and
// out. It serves both protocol eras: a request whose _meta carries
// io.modelcontextprotocol/protocolVersion, and server/discover, follow the
// stateless 2026-07-28 revision; any other request follows the
// initialize-based revisions up to 2025-11-25. When in ends it waits for the probes in flight and returns; when ctx
// is done it cancels them and returns. Up to mcpMaxProbes probes run
// concurrently, at most one per target, as the MCP specification asks
// servers to rate limit tool calls; a call over either limit returns a
// tool error. A notifications/cancelled message stops the probe it names.
func serveMCP(ctx context.Context, in io.Reader, out io.Writer) error {
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &mcpServer{ctx: probeCtx, out: out, inflight: map[string]context.CancelFunc{}, targets: map[string]bool{}}
	defer s.wg.Wait()

	lines := make(chan []byte)
	done := make(chan struct{})
	defer close(done)
	readErr := make(chan error, 1)
	go func() { readErr <- readMessages(in, lines, done) }()
	for {
		select {
		case <-ctx.Done():
			cancel()
			return nil
		case line, ok := <-lines:
			if !ok {
				return <-readErr
			}
			s.dispatch(line)
		}
	}
}

// readMessages sends each non-empty line of in to lines, and nil for a line
// longer than mcpMaxMessage, which it skips.
func readMessages(in io.Reader, lines chan<- []byte, done <-chan struct{}) error {
	defer close(lines)
	r := bufio.NewReaderSize(in, 64<<10)
	var buf []byte
	tooLong := false
	for {
		chunk, err := r.ReadSlice('\n')
		if !tooLong && len(buf)+len(chunk) > mcpMaxMessage {
			tooLong, buf = true, buf[:0]
		}
		if !tooLong {
			buf = append(buf, chunk...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		var line []byte
		send := tooLong
		if !tooLong {
			if t := bytes.TrimSpace(buf); len(t) > 0 {
				line, send = append([]byte(nil), t...), true
			}
		}
		buf, tooLong = buf[:0], false
		if send {
			select {
			case lines <- line:
			case <-done:
				return nil
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (s *mcpServer) dispatch(line []byte) {
	null := json.RawMessage("null")
	if line == nil {
		s.reply(null, nil, &rpcError{Code: rpcInvalidRequest, Message: fmt.Sprintf("message longer than %d bytes", mcpMaxMessage)})
		return
	}
	var msg rpcMessage
	if err := json.Unmarshal(line, &msg); err != nil {
		if !json.Valid(line) {
			s.reply(null, nil, &rpcError{Code: rpcParseError, Message: "parse error: " + err.Error()})
			return
		}
		var idOnly struct {
			ID json.RawMessage `json:"id"`
		}
		id := null
		if json.Unmarshal(line, &idOnly) == nil && validID(idOnly.ID) {
			id = idOnly.ID
		}
		s.reply(id, nil, &rpcError{Code: rpcInvalidRequest, Message: "invalid request: a message is one JSON-RPC object; batches are not supported"})
		return
	}
	s.handle(msg)
}

func validID(id json.RawMessage) bool {
	if len(id) == 0 {
		return false
	}
	c := id[0]
	return c == '"' || c == '-' || (c >= '0' && c <= '9')
}

func (s *mcpServer) handle(msg rpcMessage) {
	hasID := len(msg.ID) > 0
	switch {
	case string(msg.ID) == "null":
		s.reply(json.RawMessage("null"), nil, &rpcError{Code: rpcInvalidRequest, Message: "id must be a string or a number, not null"})
		return
	case !hasID:
		if msg.Method != "" && msg.JSONRPC == "2.0" {
			s.notification(msg)
		}
		return
	case !validID(msg.ID):
		s.reply(json.RawMessage("null"), nil, &rpcError{Code: rpcInvalidRequest, Message: "id must be a string or a number"})
		return
	case msg.JSONRPC != "2.0":
		s.reply(msg.ID, nil, &rpcError{Code: rpcInvalidRequest, Message: `jsonrpc must be "2.0"`})
		return
	case msg.Method == "":
		s.reply(msg.ID, nil, &rpcError{Code: rpcInvalidRequest, Message: "method is required"})
		return
	}
	if modern, rerr := modernRequest(msg); rerr != nil {
		s.reply(msg.ID, nil, rerr)
		return
	} else if modern {
		s.handleModern(msg)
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
		s.toolsCall(msg, false)
	default:
		s.reply(msg.ID, nil, &rpcError{Code: rpcMethodNotFound, Message: "method not found: " + msg.Method})
	}
}

func modernRequest(msg rpcMessage) (bool, *rpcError) {
	var p struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	_ = json.Unmarshal(msg.Params, &p)
	rawVersion, modern := p.Meta[metaProtocolVersion]
	if !modern {
		if msg.Method == "server/discover" {
			return false, &rpcError{Code: rpcInvalidParams, Message: "invalid params: _meta must carry " + metaProtocolVersion + " and " + metaClientCapabilities}
		}
		return false, nil
	}
	var version string
	if json.Unmarshal(rawVersion, &version) != nil || version == "" {
		return false, &rpcError{Code: rpcInvalidParams, Message: "invalid params: " + metaProtocolVersion + " must be a non-empty string"}
	}
	if !slices.Contains(mcpModernVersions, version) {
		return false, &rpcError{Code: rpcUnsupportedVer, Message: "Unsupported protocol version", Data: map[string]any{
			"supported": slices.Concat(mcpModernVersions, mcpProtocolVersions),
			"requested": version,
		}}
	}
	var caps map[string]any
	if raw, ok := p.Meta[metaClientCapabilities]; !ok || json.Unmarshal(raw, &caps) != nil || caps == nil {
		return false, &rpcError{Code: rpcInvalidParams, Message: "invalid params: _meta must carry " + metaClientCapabilities + " as an object"}
	}
	return true, nil
}

func (s *mcpServer) handleModern(msg rpcMessage) {
	switch msg.Method {
	case "server/discover":
		s.reply(msg.ID, map[string]any{
			"resultType":        "complete",
			"supportedVersions": slices.Concat(mcpModernVersions, mcpProtocolVersions),
			"capabilities":      map[string]any{"tools": map[string]any{}},
			"instructions":      mcpInstructions,
			"ttlMs":             mcpCacheTTLMillis,
			"cacheScope":        "public",
			"_meta":             map[string]any{metaServerInfo: serverInfo()},
		}, nil)
	case "tools/list":
		s.reply(msg.ID, map[string]any{
			"resultType": "complete",
			"tools":      mcpTools(),
			"ttlMs":      mcpCacheTTLMillis,
			"cacheScope": "public",
		}, nil)
	case "tools/call":
		s.toolsCall(msg, true)
	default:
		s.reply(msg.ID, nil, &rpcError{Code: rpcMethodNotFound, Message: "method not found: " + msg.Method})
	}
}

func serverInfo() map[string]any {
	return map[string]any{
		"name":       "smtpcheck",
		"title":      "smtpcheck",
		"version":    smtpcheck.Version(),
		"websiteUrl": "https://afluem.github.io/smtpcheck/",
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
		"serverInfo":      serverInfo(),
		"instructions":    mcpInstructions,
	}
}

func (s *mcpServer) toolsCall(msg rpcMessage, modern bool) {
	complete := func(result map[string]any) map[string]any {
		if modern {
			result["resultType"] = "complete"
		}
		return result
	}
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(msg.Params, &p); err != nil {
		s.reply(msg.ID, nil, &rpcError{Code: rpcInvalidParams, Message: "invalid params: " + err.Error()})
		return
	}
	if len(p.Arguments) == 0 || string(p.Arguments) == "null" {
		p.Arguments = json.RawMessage("{}")
	}
	switch p.Name {
	case "explain_code":
		s.reply(msg.ID, complete(explainCode(p.Arguments)), nil)
	case "probe":
		var t struct {
			Target string `json:"target"`
		}
		_ = json.Unmarshal(p.Arguments, &t)
		target := strings.ToLower(t.Target)
		ctx, cancel := context.WithCancel(s.ctx)
		key := string(msg.ID)
		s.mu.Lock()
		if _, busy := s.inflight[key]; busy {
			s.mu.Unlock()
			cancel()
			s.reply(msg.ID, nil, &rpcError{Code: rpcInvalidRequest, Message: "request id " + key + " is already in use by a probe in flight"})
			return
		}
		if len(s.inflight) >= mcpMaxProbes {
			s.mu.Unlock()
			cancel()
			s.reply(msg.ID, complete(toolError("%d probes are already in flight; wait for one to finish", mcpMaxProbes)), nil)
			return
		}
		if target != "" && s.targets[target] {
			s.mu.Unlock()
			cancel()
			s.reply(msg.ID, complete(toolError("a probe of %s is already in flight; wait for it to finish", t.Target)), nil)
			return
		}
		s.inflight[key] = cancel
		if target != "" {
			s.targets[target] = true
		}
		s.mu.Unlock()
		s.wg.Go(func() {
			defer func() {
				s.mu.Lock()
				delete(s.inflight, key)
				if target != "" {
					delete(s.targets, target)
				}
				s.mu.Unlock()
				cancel()
			}()
			result, canceled := probeTool(ctx, p.Arguments)
			if canceled {
				return
			}
			s.reply(msg.ID, complete(result), nil)
		})
	default:
		s.reply(msg.ID, nil, &rpcError{Code: rpcInvalidParams, Message: "unknown tool: " + p.Name})
	}
}

func (s *mcpServer) reply(id json.RawMessage, result any, rerr *rpcError) {
	b, err := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: id, Result: result, Error: rerr})
	if err != nil {
		b, _ = json.Marshal(rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: rpcInternalError, Message: "internal error: " + err.Error()}})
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
						"description": "Overall limit for the probe in seconds, from DNS to QUIT. Default 30.",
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

func decodeArgs(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func probeTool(ctx context.Context, raw json.RawMessage) (result map[string]any, canceled bool) {
	var in struct {
		Target         string   `json:"target"`
		TLS            string   `json:"tls"`
		TimeoutSeconds *float64 `json:"timeout_seconds"`
		ServerName     string   `json:"server_name"`
		Network        string   `json:"network"`
	}
	if err := decodeArgs(raw, &in); err != nil {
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
	if t := in.TimeoutSeconds; t != nil {
		if *t != math.Trunc(*t) || *t < 1 || *t > mcpMaxTimeout {
			return toolError("timeout_seconds must be a whole number from 1 to %d", mcpMaxTimeout), false
		}
		p.Timeout = time.Duration(*t) * time.Second
	}
	p.ServerName = in.ServerName
	p.Network = in.Network
	report, err := p.Probe(ctx, in.Target)
	if report == nil {
		return toolError("%v", err), false
	}
	if ctx.Err() != nil {
		return nil, true
	}
	return toolResult(report, false), false
}

func explainCode(raw json.RawMessage) map[string]any {
	var in struct {
		Code string `json:"code"`
	}
	if err := decodeArgs(raw, &in); err != nil || in.Code == "" {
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
	return toolError("unknown code %q; every finding code and failure kind is listed at https://afluem.github.io/smtpcheck/docs/reference/", in.Code)
}
