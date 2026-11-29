package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ehloguild/smtpcheck"
	"github.com/ehloguild/smtpcheck/internal/smtptest"
)

var update = flag.Bool("update", false, "rewrite golden files")

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./cmd/smtpcheck -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("output differs from %s (run go test ./cmd/smtpcheck -update)\ngot:\n%s\nwant:\n%s", path, got, want)
	}
}

func fixedReport() *smtpcheck.Report {
	ms := func(f float64) time.Duration { return time.Duration(f * float64(time.Millisecond)) }
	reply := func(code int, lines ...string) *smtpcheck.Reply {
		return &smtpcheck.Reply{Code: code, Lines: lines}
	}
	addr := netip.MustParseAddrPort("203.0.113.25:587")
	start := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	before := &smtpcheck.Extensions{Source: "EHLO", List: []smtpcheck.Extension{
		{Keyword: "PIPELINING"}, {Keyword: "SIZE", Params: []string{"35882577"}}, {Keyword: "STARTTLS"},
	}}
	after := &smtpcheck.Extensions{Source: "EHLO", List: []smtpcheck.Extension{
		{Keyword: "PIPELINING"}, {Keyword: "SIZE", Params: []string{"35882577"}},
		{Keyword: "AUTH", Params: []string{"PLAIN", "LOGIN"}}, {Keyword: "ENHANCEDSTATUSCODES"},
		{Keyword: "8BITMIME"}, {Keyword: "SMTPUTF8"}, {Keyword: "CHUNKING"},
	}}
	return &smtpcheck.Report{
		Target:     "smtp.example.com:587",
		Mode:       smtpcheck.TLSStartTLS,
		Addresses:  []netip.Addr{addr.Addr(), netip.MustParseAddr("2001:db8::25")},
		RemoteAddr: addr,
		Start:      start,
		Duration:   ms(131.4),
		Stages: []smtpcheck.Stage{
			{Name: "resolve", Duration: ms(3.2)},
			{Name: "connect", Address: addr, Duration: ms(24.1)},
			{Name: "greeting", Reply: reply(220, "smtp.example.com ESMTP \x1b[31mready"), Duration: ms(18.4)},
			{Name: "ehlo", Command: "EHLO [192.0.2.10]", Reply: reply(250, "smtp.example.com Hello", "PIPELINING", "SIZE 35882577", "STARTTLS"), Duration: ms(12.0)},
			{Name: "starttls", Command: "STARTTLS", Reply: reply(220, "2.0.0 Ready to start TLS"), Duration: ms(5.3)},
			{Name: "tls", Duration: ms(41.7)},
			{Name: "ehlo_tls", Command: "EHLO [192.0.2.10]", Reply: reply(250, "smtp.example.com Hello"), Duration: ms(11.2)},
			{Name: "quit", Command: "QUIT", Reply: reply(221, "2.0.0 Bye"), Duration: ms(2.0)},
		},
		Extensions:         before,
		ExtensionsAfterTLS: after,
		TLS: &smtpcheck.TLS{
			Version:     tls.VersionTLS13,
			CipherSuite: tls.TLS_AES_128_GCM_SHA256,
			ServerName:  "smtp.example.com",
			Identity:    "smtp.example.com",
			Certificates: []smtpcheck.Certificate{{
				Subject:  "CN=smtp.example.com",
				Issuer:   "CN=Example Issuing CA,O=Example",
				NotAfter: start.Add(30*24*time.Hour + time.Hour),
			}},
		},
		Findings: []smtpcheck.Finding{{
			Code: smtpcheck.FindingExtensionsChangedAfterTLS, Stage: "ehlo_tls",
			Message: "After TLS the server added AUTH PLAIN LOGIN, ENHANCEDSTATUSCODES, 8BITMIME, SMTPUTF8, CHUNKING.",
		}},
	}
}

func TestRenderSuccess(t *testing.T) {
	var b bytes.Buffer
	render(&b, fixedReport(), false)
	golden(t, "success.golden", b.Bytes())
	if strings.Contains(b.String(), "\x1b") {
		t.Fatal("server text reached the terminal unescaped")
	}
}

func TestRenderFailure(t *testing.T) {
	r := fixedReport()
	r.Stages = r.Stages[:2]
	r.Stages = append(r.Stages, smtpcheck.Stage{Name: "greeting", Duration: 30 * time.Second,
		Err: errors.New("no response within the 30s probe timeout")})
	r.Greeting, r.Extensions, r.ExtensionsAfterTLS, r.TLS, r.Findings = nil, nil, nil, nil, nil
	r.Duration = 30*time.Second + 27*time.Millisecond
	r.Failure = &smtpcheck.Failure{Stage: "greeting", Kind: smtpcheck.FailureTimeout, Err: r.Stages[2].Err,
		Hint: "The server did not send an SMTP greeting. If this port expects implicit TLS, probe it with TLS mode implicit (CLI --tls implicit)."}
	var b bytes.Buffer
	render(&b, r, false)
	golden(t, "failure.golden", b.Bytes())
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(context.Background(), args, &out, &errOut, false, false)
	return code, out.String(), errOut.String()
}

func TestRunExitCodes(t *testing.T) {
	ok := smtptest.NewServer(t, smtptest.Session{}.Handle)
	rejecting := smtptest.NewServer(t, func(c *smtptest.Conn) { c.Send("554 no service") })

	code, out, errOut := runCLI(t, ok.Addr)
	if code != exitOK || errOut != "" || !strings.Contains(out, "starttls_not_advertised") {
		t.Errorf("success: code %d, stderr %q\n%s", code, errOut, out)
	}

	code, out, _ = runCLI(t, rejecting.Addr, "--json")
	var m map[string]any
	if code != exitFailed || json.Unmarshal([]byte(out), &m) != nil || m["failure"] == nil {
		t.Errorf("rejected: code %d, stdout not a JSON report with failure:\n%s", code, out)
	}

	for _, args := range [][]string{{}, {"a:25", "b:25"}, {"smtp.example.com"}, {"-tls", "required", "a:25"}, {"-4", "-6", "a:25"}, {"--cafile", "/nonexistent", "a:25"}} {
		code, out, errOut := runCLI(t, args...)
		if code != exitUsage || out != "" || errOut == "" {
			t.Errorf("args %q: code %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
	if code, _, errOut := runCLI(t, "-h"); code != exitOK || !strings.Contains(errOut, "Exit status") {
		t.Errorf("-h: code %d", code)
	}
	if code, out, _ := runCLI(t, "--version"); code != exitOK || !strings.HasPrefix(out, "smtpcheck ") {
		t.Errorf("--version: code %d, %q", code, out)
	}
}

func TestRunInterrupted(t *testing.T) {
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) { _, _ = c.ReadLine() })
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	var out, errOut bytes.Buffer
	if code := run(ctx, []string{srv.Addr, "--json"}, &out, &errOut, false, false); code != exitInterrupted {
		t.Fatalf("code = %d", code)
	}
	if !json.Valid(out.Bytes()) {
		t.Fatalf("partial report is not valid JSON: %s", out.String())
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"plain":           "plain",
		"a\x1b[2Jb":       `a\x1b[2Jb`,
		"tab\there":       `tab\x09here`,
		"caf\xc3\xa9":     "café",
		"bad\xffbyte":     `bad\xffbyte`,
		"c1\u009bcontrol": `c1\x9bcontrol`,
	} {
		if got := clean(in); got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRunJSONErrors(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code string
	}{
		{[]string{"--json"}, "usage"},
		{[]string{"--json", "smtp.example.com"}, "invalid_target"},
		{[]string{"--json", "--helo", "bad name", "192.0.2.1:25"}, "invalid_config"},
		{[]string{"--json", "--bogus", "a:25"}, "usage"},
		{[]string{"a:25", "--json", "--fail-on", "nope"}, "usage"},
	} {
		code, out, errOut := runCLI(t, tc.args...)
		var m struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		if code != exitUsage || json.Unmarshal([]byte(out), &m) != nil || m.Error.Code != tc.code || m.Error.Message == "" || errOut == "" {
			t.Errorf("args %q: exit %d, stdout %q", tc.args, code, out)
		}
	}
}

func TestRunFailOn(t *testing.T) {
	srv := smtptest.NewServer(t, smtptest.Session{}.Handle)
	if code, _, _ := runCLI(t, srv.Addr, "--fail-on", "starttls_not_advertised"); code != exitFindings {
		t.Errorf("listed finding: exit %d, want %d", code, exitFindings)
	}
	if code, _, _ := runCLI(t, srv.Addr, "--fail-on", "certificate_expired"); code != exitOK {
		t.Errorf("unlisted finding: exit %d, want 0", code)
	}
	if code, _, _ := runCLI(t, srv.Addr, "--fail-on", "any"); code != exitFindings {
		t.Errorf("any: exit %d, want %d", code, exitFindings)
	}
}

func TestCLIReference(t *testing.T) {
	_, _, help := runCLI(t, "-h")
	page := "---\ntitle: CLI\ndescription: \"Flags, exit codes and output of the smtpcheck command.\"\nweight: 1\n---\n\n" +
		"<!-- Generated from `smtpcheck -h` by `just golden`. -->\n\n" +
		"`smtpcheck` is a thin layer over the Go library. Flags may come before or after the target.\n\n" +
		"```text\n" + help + "```\n"
	path := filepath.Join("..", "..", "docs", "content", "docs", "reference", "cli.md")
	if *update {
		if err := os.WriteFile(path, []byte(page), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if want, err := os.ReadFile(path); err != nil || string(want) != page {
		t.Errorf("docs/content/docs/reference/cli.md is out of date with the flags; run: just golden")
	}
}

func TestJSONFlagSpellings(t *testing.T) {
	for _, arg := range []string{"-json", "--json", "--json=true", "-json=1", "--json=t", "--json=TRUE"} {
		code, out, _ := runCLI(t, arg, "smtp.example.com")
		var v struct {
			Error struct{ Code string } `json:"error"`
		}
		if code != exitUsage || json.Unmarshal([]byte(out), &v) != nil || v.Error.Code == "" {
			t.Errorf("%s with a bad target: exit %d, stdout %q; want exit 2 and a JSON error", arg, code, out)
		}
	}
	if code, out, _ := runCLI(t, "--json=false", "smtp.example.com"); code != exitUsage || out != "" {
		t.Errorf("--json=false: exit %d, stdout %q", code, out)
	}
}

func TestJSONVersion(t *testing.T) {
	code, out, _ := runCLI(t, "--json", "--version")
	var v struct {
		Version string `json:"smtpcheck_version"`
	}
	if code != exitOK || json.Unmarshal([]byte(out), &v) != nil || v.Version == "" {
		t.Errorf("--json --version: exit %d, stdout %q", code, out)
	}
}
