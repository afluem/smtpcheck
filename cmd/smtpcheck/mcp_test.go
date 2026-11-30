package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ehloguild/smtpcheck/internal/smtptest"
)

type mcpSession struct {
	t    *testing.T
	in   *io.PipeWriter
	out  chan map[string]any
	done chan error
}

func startMCP(t *testing.T) *mcpSession {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	s := &mcpSession{t: t, in: inW, out: make(chan map[string]any, 16), done: make(chan error, 1)}
	go func() {
		s.done <- serveMCP(context.Background(), inR, outW)
		_ = outW.Close()
	}()
	go func() {
		sc := bufio.NewScanner(outR)
		sc.Buffer(make([]byte, 1<<20), 4<<20)
		for sc.Scan() {
			var m map[string]any
			if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
				t.Errorf("server wrote invalid JSON %q: %v", sc.Text(), err)
				continue
			}
			s.out <- m
		}
		close(s.out)
	}()
	t.Cleanup(func() { _ = inW.Close() })
	return s
}

func (s *mcpSession) send(line string) {
	s.t.Helper()
	if _, err := io.WriteString(s.in, line+"\n"); err != nil {
		s.t.Fatal(err)
	}
}

func (s *mcpSession) recv() map[string]any {
	s.t.Helper()
	select {
	case m, ok := <-s.out:
		if !ok {
			s.t.Fatal("server closed its output")
		}
		return m
	case <-time.After(10 * time.Second):
		s.t.Fatal("no response within 10s")
	}
	return nil
}

func (s *mcpSession) call(id int, method, params string) map[string]any {
	s.t.Helper()
	if params == "" {
		params = "{}"
	}
	s.send(`{"jsonrpc":"2.0","id":` + strconv.Itoa(id) + `,"method":"` + method + `","params":` + params + `}`)
	m := s.recv()
	if got := m["id"]; got != float64(id) {
		s.t.Fatalf("response id = %v, want %d: %v", got, id, m)
	}
	return m
}

func result(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	r, ok := m["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result in %v", m)
	}
	return r
}

func errorCode(t *testing.T, m map[string]any) float64 {
	t.Helper()
	e, ok := m["error"].(map[string]any)
	if !ok {
		t.Fatalf("no error in %v", m)
	}
	return e["code"].(float64)
}

func TestMCPInitializeNegotiatesVersion(t *testing.T) {
	s := startMCP(t)
	r := result(t, s.call(1, "initialize", `{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}`))
	if r["protocolVersion"] != "2025-06-18" {
		t.Errorf("protocolVersion = %v; a supported request is echoed", r["protocolVersion"])
	}
	if r["serverInfo"].(map[string]any)["name"] != "smtpcheck" || r["capabilities"].(map[string]any)["tools"] == nil {
		t.Errorf("initialize result = %v", r)
	}
	r = result(t, s.call(2, "initialize", `{"protocolVersion":"1999-01-01"}`))
	if r["protocolVersion"] != mcpProtocolVersions[0] {
		t.Errorf("protocolVersion = %v; an unknown request gets the latest supported", r["protocolVersion"])
	}
}

func TestMCPToolsList(t *testing.T) {
	s := startMCP(t)
	tools := result(t, s.call(1, "tools/list", ""))["tools"].([]any)
	var names []string
	for _, tool := range tools {
		tm := tool.(map[string]any)
		names = append(names, tm["name"].(string))
		if tm["annotations"].(map[string]any)["readOnlyHint"] != true {
			t.Errorf("%s is not marked read-only", tm["name"])
		}
	}
	if strings.Join(names, ",") != "probe,explain_code" {
		t.Errorf("tools = %v", names)
	}
}

func TestMCPProbe(t *testing.T) {
	srv := smtptest.NewServer(t, smtptest.Session{}.Handle)
	s := startMCP(t)
	r := result(t, s.call(1, "tools/call", `{"name":"probe","arguments":{"target":"`+srv.Addr+`","tls":"none","timeout_seconds":5}}`))
	if r["isError"] == true {
		t.Fatalf("isError: %v", r)
	}
	rep := r["structuredContent"].(map[string]any)
	if rep["target"] != srv.Addr || rep["schema_version"] != float64(1) || rep["failure"] != nil {
		t.Errorf("report = %v", rep)
	}
	text := r["content"].([]any)[0].(map[string]any)["text"].(string)
	var fromText map[string]any
	if err := json.Unmarshal([]byte(text), &fromText); err != nil || fromText["target"] != srv.Addr {
		t.Errorf("text content is not the JSON report: %q", text)
	}
}

func TestMCPProbeInvalidArguments(t *testing.T) {
	s := startMCP(t)
	for i, args := range []string{
		`{"target":"no-port"}`,
		`{"target":"smtp.example.com:587","tls":"sometimes"}`,
		`{"target":"smtp.example.com:587","timeout_seconds":500}`,
		`{"target":"smtp.example.com:587","extra":true}`,
		`{"target":"smtp.example.com:587","network":"udp"}`,
		`{"target":"smtp.example.com:587","timeout_seconds":-1}`,
		`{"target":"smtp.example.com:587","timeout_seconds":0}`,
		`{}`,
	} {
		r := result(t, s.call(i+1, "tools/call", `{"name":"probe","arguments":`+args+`}`))
		if r["isError"] != true {
			t.Errorf("%s: isError = %v; want a tool error", args, r["isError"])
		}
	}
}

func TestMCPExplainCode(t *testing.T) {
	s := startMCP(t)
	r := result(t, s.call(1, "tools/call", `{"name":"explain_code","arguments":{"code":"certificate_expired"}}`))
	if c := r["structuredContent"].(map[string]any); c["kind"] != "finding" || c["meaning"] == "" || !strings.HasSuffix(c["doc_url"].(string), "/findings/certificate_expired/") {
		t.Errorf("finding = %v", c)
	}
	r = result(t, s.call(2, "tools/call", `{"name":"explain_code","arguments":{"code":"timeout"}}`))
	if c := r["structuredContent"].(map[string]any); c["kind"] != "failure" || c["check"] == "" {
		t.Errorf("failure = %v", c)
	}
	r = result(t, s.call(3, "tools/call", `{"name":"explain_code","arguments":{"code":"made_up"}}`))
	if r["isError"] != true {
		t.Errorf("unknown code: %v", r)
	}
}

func TestMCPProtocolErrors(t *testing.T) {
	s := startMCP(t)
	if c := errorCode(t, s.call(1, "server/discover", "")); c != rpcInvalidParams {
		t.Errorf("server/discover without _meta: code = %v; the request is malformed", c)
	}
	if c := errorCode(t, s.call(2, "tools/call", `{"name":"send_mail"}`)); c != rpcInvalidParams {
		t.Errorf("unknown tool code = %v", c)
	}
	s.send(`{not json`)
	if c := errorCode(t, s.recv()); c != rpcParseError {
		t.Errorf("parse error code = %v", c)
	}
	s.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if m := s.call(3, "ping", ""); m["result"] == nil {
		t.Errorf("ping = %v; a notification gets no reply, so the next message is the ping's", m)
	}
}

func TestMCPCancelStopsProbe(t *testing.T) {
	closed := make(chan struct{})
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		_, _ = c.Read(make([]byte, 1))
		close(closed)
	})
	s := startMCP(t)
	s.send(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"probe","arguments":{"target":"` + srv.Addr + `","timeout_seconds":60}}}`)
	time.Sleep(200 * time.Millisecond)
	s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7,"reason":"test"}}`)
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("the probe kept its connection open after notifications/cancelled")
	}
	if m := s.call(8, "ping", ""); m["result"] == nil {
		t.Errorf("ping = %v", m)
	}
	_ = s.in.Close()
	if err := <-s.done; err != nil {
		t.Fatal(err)
	}
	for m := range s.out {
		t.Errorf("canceled request got a response: %v", m)
	}
}

func TestRunMCPRejectsArguments(t *testing.T) {
	var errOut bytes.Buffer
	if code := runMCP(context.Background(), []string{"--json"}, strings.NewReader(""), io.Discard, &errOut); code != exitUsage {
		t.Errorf("exit %d, want %d", code, exitUsage)
	}
}

func TestRunMCPServesUntilEOF(t *testing.T) {
	var out, errOut bytes.Buffer
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n")
	if code := runMCP(context.Background(), nil, in, &out, &errOut); code != exitOK {
		t.Fatalf("exit %d, want %d; stderr %q", code, exitOK, errOut.String())
	}
	if !strings.Contains(out.String(), `"id":1`) {
		t.Errorf("stdout = %q", out.String())
	}
}

func TestMCPRejectsNonV2Request(t *testing.T) {
	s := startMCP(t)
	s.send(`{"jsonrpc":"1.0","id":1,"method":"ping"}`)
	if c := errorCode(t, s.recv()); c != rpcInvalidRequest {
		t.Errorf("code = %v, want %d", c, rpcInvalidRequest)
	}
}

func TestMCPInvalidMessages(t *testing.T) {
	s := startMCP(t)
	for _, tc := range []struct {
		line   string
		code   float64
		wantID any
	}{
		{`{"jsonrpc":"2.0","id":5}`, rpcInvalidRequest, float64(5)},
		{`{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}`, rpcInvalidRequest, nil},
		{`{"jsonrpc":"2.0","id":6,"method":5}`, rpcInvalidRequest, float64(6)},
		{`[{"jsonrpc":"2.0","id":7,"method":"ping"}]`, rpcInvalidRequest, nil},
	} {
		s.send(tc.line)
		m := s.recv()
		if c := errorCode(t, m); c != tc.code || m["id"] != tc.wantID {
			t.Errorf("%s: code %v id %v, want %v id %v", tc.line, c, m["id"], tc.code, tc.wantID)
		}
	}
}

func TestMCPSurvivesOversizedLine(t *testing.T) {
	s := startMCP(t)
	s.send(`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"` + strings.Repeat("a", mcpMaxMessage) + `"}}`)
	if c := errorCode(t, s.recv()); c != rpcInvalidRequest {
		t.Errorf("oversized line: code %v", c)
	}
	if m := s.call(2, "ping", ""); m["result"] == nil {
		t.Errorf("ping after an oversized line = %v", m)
	}
}

func TestMCPStopsWhenContextIsDone(t *testing.T) {
	inR, inW := io.Pipe()
	defer inW.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- runMCP(ctx, nil, inR, io.Discard, io.Discard) }()
	cancel()
	select {
	case code := <-done:
		if code != exitInterrupted {
			t.Errorf("exit %d, want %d", code, exitInterrupted)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serveMCP kept running with stdin open after its context was done")
	}
}

func TestMCPAnswersProbesBeforeEOF(t *testing.T) {
	var out bytes.Buffer
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"probe","arguments":{"target":"bad"}}}` + "\n")
	if err := serveMCP(context.Background(), in, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"isError":true`) {
		t.Errorf("a probe sent just before EOF got no answer: %q", out.String())
	}
}

func TestMCPRejectsReusedProbeID(t *testing.T) {
	release := make(chan struct{})
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) { <-release })
	defer close(release)
	s := startMCP(t)
	probe := `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"probe","arguments":{"target":"` + srv.Addr + `","timeout_seconds":5}}}`
	s.send(probe)
	time.Sleep(100 * time.Millisecond)
	s.send(probe)
	if c := errorCode(t, s.recv()); c != rpcInvalidRequest {
		t.Errorf("reused id: code %v", c)
	}
}

func toolErrorText(t *testing.T, m map[string]any) string {
	t.Helper()
	r := result(t, m)
	if r["isError"] != true {
		t.Fatalf("not a tool error: %v", r)
	}
	content, _ := r["content"].([]any)
	if len(content) == 0 {
		t.Fatalf("tool error without content: %v", r)
	}
	text, _ := content[0].(map[string]any)["text"].(string)
	return text
}

func TestMCPCapsProbesInFlight(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	var targets []string
	for range mcpMaxProbes + 1 {
		srv := smtptest.NewServer(t, func(c *smtptest.Conn) { <-release })
		targets = append(targets, srv.Addr)
	}
	s := startMCP(t)
	for i, target := range targets[:mcpMaxProbes] {
		s.send(`{"jsonrpc":"2.0","id":` + strconv.Itoa(100+i) + `,"method":"tools/call","params":{"name":"probe","arguments":{"target":"` + target + `","timeout_seconds":10}}}`)
	}
	time.Sleep(200 * time.Millisecond)
	m := s.call(200, "tools/call", `{"name":"probe","arguments":{"target":"`+targets[mcpMaxProbes]+`","timeout_seconds":10}}`)
	if msg := toolErrorText(t, m); !strings.Contains(msg, "already in flight") {
		t.Errorf("probe over the limit: %q", msg)
	}
}

func TestMCPAllowsOneProbePerTarget(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) { <-release })
	s := startMCP(t)
	s.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"probe","arguments":{"target":"` + srv.Addr + `","timeout_seconds":10}}}`)
	time.Sleep(100 * time.Millisecond)
	m := s.call(2, "tools/call", `{"name":"probe","arguments":{"target":"`+strings.ToUpper(srv.Addr)+`","timeout_seconds":10}}`)
	if msg := toolErrorText(t, m); !strings.Contains(msg, "already in flight") {
		t.Errorf("second probe of the same target: %q", msg)
	}
}

func TestMCPTimeoutAcceptsWholeNumberFloats(t *testing.T) {
	srv := smtptest.NewServer(t, smtptest.Session{}.Handle)
	s := startMCP(t)
	r := result(t, s.call(1, "tools/call", `{"name":"probe","arguments":{"target":"`+srv.Addr+`","timeout_seconds":5.0}}`))
	if r["isError"] == true {
		t.Errorf("timeout_seconds 5.0 rejected: %v", r)
	}
	if msg := toolErrorText(t, s.call(2, "tools/call", `{"name":"probe","arguments":{"target":"`+srv.Addr+`","timeout_seconds":2.5}}`)); !strings.Contains(msg, "whole number") {
		t.Errorf("timeout_seconds 2.5: %q", msg)
	}
}

func TestMCPNullIDIsAnInvalidRequest(t *testing.T) {
	s := startMCP(t)
	s.send(`{"jsonrpc":"2.0","id":null,"method":"ping"}`)
	m := s.recv()
	if c := errorCode(t, m); c != rpcInvalidRequest || m["id"] != nil {
		t.Errorf("id null: code %v id %v", c, m["id"])
	}
}

func TestMCPDoesNotNegotiateBatchingRevision(t *testing.T) {
	s := startMCP(t)
	r := result(t, s.call(1, "initialize", `{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}`))
	if r["protocolVersion"] == "2025-03-26" {
		t.Error("2025-03-26 requires receiving JSON-RPC batches, which this server does not support")
	}
}

const modernMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"t","version":"0"}}`

func TestMCPDiscover(t *testing.T) {
	s := startMCP(t)
	r := result(t, s.call(1, "server/discover", "{"+modernMeta+"}"))
	versions, _ := r["supportedVersions"].([]any)
	if r["resultType"] != "complete" || len(versions) == 0 || versions[0] != "2026-07-28" {
		t.Fatalf("discover = %v", r)
	}
	if caps, _ := r["capabilities"].(map[string]any); caps["tools"] == nil {
		t.Errorf("capabilities = %v; tools must be declared", r["capabilities"])
	}
	if r["instructions"] != mcpInstructions || r["cacheScope"] != "public" || r["ttlMs"] != float64(mcpCacheTTLMillis) {
		t.Errorf("discover = %v", r)
	}
	info, _ := r["_meta"].(map[string]any)[metaServerInfo].(map[string]any)
	if info["name"] != "smtpcheck" || info["version"] == "" {
		t.Errorf("serverInfo = %v", info)
	}
}

func TestMCPModernRequestsCarryTheirMeta(t *testing.T) {
	s := startMCP(t)
	for _, tc := range []struct {
		params string
		code   float64
	}{
		{`{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`, rpcInvalidParams},
		{`{"_meta":{"io.modelcontextprotocol/protocolVersion":"","io.modelcontextprotocol/clientCapabilities":{}}}`, rpcInvalidParams},
		{`{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":"x"}}`, rpcInvalidParams},
	} {
		if c := errorCode(t, s.call(1, "tools/list", tc.params)); c != tc.code {
			t.Errorf("%s: code %v, want %v", tc.params, c, tc.code)
		}
	}
}

func TestMCPModernUnsupportedVersion(t *testing.T) {
	s := startMCP(t)
	m := s.call(1, "server/discover", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"1900-01-01","io.modelcontextprotocol/clientCapabilities":{}}}`)
	if c := errorCode(t, m); c != rpcUnsupportedVer {
		t.Fatalf("code = %v", c)
	}
	data, _ := m["error"].(map[string]any)["data"].(map[string]any)
	supported, _ := data["supported"].([]any)
	if data["requested"] != "1900-01-01" || len(supported) == 0 || supported[0] != "2026-07-28" {
		t.Errorf("data = %v", data)
	}
}

func TestMCPModernToolsListAndCall(t *testing.T) {
	s := startMCP(t)
	r := result(t, s.call(1, "tools/list", "{"+modernMeta+"}"))
	if r["resultType"] != "complete" || r["cacheScope"] != "public" || r["ttlMs"] == nil || len(r["tools"].([]any)) != 2 {
		t.Errorf("tools/list = %v", r)
	}
	r = result(t, s.call(2, "tools/call", `{"name":"explain_code","arguments":{"code":"timeout"},`+modernMeta+"}"))
	if r["resultType"] != "complete" || r["isError"] == true {
		t.Errorf("tools/call = %v", r)
	}
	srv := smtptest.NewServer(t, smtptest.Session{}.Handle)
	r = result(t, s.call(3, "tools/call", `{"name":"probe","arguments":{"target":"`+srv.Addr+`","timeout_seconds":5},`+modernMeta+"}"))
	if r["resultType"] != "complete" || r["structuredContent"] == nil {
		t.Errorf("probe = %v", r)
	}
	if c := errorCode(t, s.call(4, "ping", "{"+modernMeta+"}")); c != rpcMethodNotFound {
		t.Errorf("ping in 2026-07-28: code %v; the revision removed it", c)
	}
}

func TestMCPLegacyResultsHaveNoResultType(t *testing.T) {
	s := startMCP(t)
	r := result(t, s.call(1, "tools/list", ""))
	if _, ok := r["resultType"]; ok {
		t.Errorf("legacy tools/list = %v", r)
	}
	if m := s.call(2, "ping", ""); m["result"] == nil {
		t.Errorf("legacy ping = %v", m)
	}
}
