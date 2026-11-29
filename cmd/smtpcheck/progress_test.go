package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ehloguild/smtpcheck"
	"github.com/ehloguild/smtpcheck/internal/smtptest"
)

func TestShowProgress(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	for _, tc := range []struct {
		name           string
		stderr, stdout bool
		getenv         func(string) string
		want           bool
	}{
		{"person at a terminal", true, true, env(), true},
		{"stdout piped to jq", true, false, env(), true},
		{"stderr redirected", false, true, env(), false},
		{"dumb terminal", true, true, env("TERM", "dumb"), false},
		{"declared agent", true, true, env("AI_AGENT", "my-agent"), false},
		{"agent set to false", true, true, env("AGENT", "false"), true},
		{"codex pseudo-terminal", true, true, env("CODEX_SANDBOX", "seatbelt"), false},
		{"claude code without a terminal on stdout", true, false, env("CLAUDECODE", "1"), false},
		{"claude code in a terminal a person types in", true, true, env("CLAUDECODE", "1"), true},
	} {
		if got := showProgress(tc.stderr, tc.stdout, tc.getenv); got != tc.want {
			t.Errorf("%s: showProgress = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestStageLabel(t *testing.T) {
	for _, tc := range []struct {
		stage   smtpcheck.StageName
		subject string
		want    string
	}{
		{smtpcheck.StageResolve, "smtp.example.com", "Resolving smtp.example.com"},
		{smtpcheck.StageConnect, "203.0.113.25:587", "Connecting to 203.0.113.25:587"},
		{smtpcheck.StageTLS, "smtp.example.com", "TLS handshake with smtp.example.com"},
		{smtpcheck.StageGreeting, "", "Waiting for the server greeting"},
		{smtpcheck.StageEHLOTLS, "EHLO [192.0.2.10]", "Sending EHLO over TLS"},
		{smtpcheck.StageResolve, strings.Repeat("a", 60) + ".example.com", "Resolving " + strings.Repeat("a", maxSubject-3) + "..."},
	} {
		if got := stageLabel(tc.stage, tc.subject); got != tc.want {
			t.Errorf("stageLabel(%s, %q) = %q, want %q", tc.stage, tc.subject, got, tc.want)
		}
	}
}

func TestProgressLineWhileWaiting(t *testing.T) {
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		time.Sleep(400 * time.Millisecond)
		smtptest.Session{}.Handle(c)
	})
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{srv.Addr, "--tls", "none"}, &out, &errOut, false, true)
	if code != exitOK {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	got := errOut.String()
	if !strings.Contains(got, "Waiting for the server greeting (0s of 30s)") {
		t.Errorf("stderr = %q; want the greeting stage with elapsed and timeout", got)
	}
	if !strings.HasSuffix(got, clearLine) {
		t.Errorf("stderr = %q; want the line erased before the report", got)
	}
	if strings.Contains(out.String(), "\x1b") || strings.Contains(out.String(), "Waiting") {
		t.Errorf("stdout = %q; progress must stay on stderr", out.String())
	}
}

func TestNoProgressForFastProbe(t *testing.T) {
	srv := smtptest.NewServer(t, smtptest.Session{}.Handle)
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{srv.Addr, "--tls", "none"}, &out, &errOut, false, true); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	if errOut.Len() != 0 {
		t.Errorf("stderr = %q; a probe under %v draws nothing", errOut.String(), progressDelay)
	}
}

func TestProgressLineFitsEightyColumns(t *testing.T) {
	p := &progress{timeout: 2 * time.Minute, label: stageLabel(smtpcheck.StageTLS, strings.Repeat("a", 200))}
	if n := utf8.RuneCountInString(p.line(0, 119*time.Second)); n >= 80 {
		t.Errorf("progress line is %d columns; a wrapped line cannot be erased with one clear", n)
	}
}
