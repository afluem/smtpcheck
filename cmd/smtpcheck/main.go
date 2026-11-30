//go:debug tlssha1=1

// Command smtpcheck inspects an SMTP endpoint without sending mail.
//
// Usage:
//
//	smtpcheck [flags] host:port
//
// Run smtpcheck -h for the flags and exit codes.
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ehloguild/smtpcheck"
)

const (
	exitOK          = 0
	exitFailed      = 1
	exitUsage       = 2
	exitFindings    = 3
	exitInterrupted = 130
)

const usage = `Usage: smtpcheck [flags] host:port
       smtpcheck mcp

Inspect an SMTP endpoint without sending mail: greeting, EHLO extensions,
STARTTLS or implicit TLS, the certificate, and the time each stage took.

Examples:
  smtpcheck smtp.example.com:587
  smtpcheck mx.example.com:25 --json
  smtpcheck smtp.example.com:465 --tls implicit
  smtpcheck smtp.example.com:587 --fail-on certificate_expired,starttls_not_advertised

smtpcheck mcp serves the probe to AI agents as an MCP server over stdio,
with the tools probe and explain_code. Add it to Claude Code with:
  claude mcp add smtpcheck -- smtpcheck mcp

Documentation:
  https://afluem.github.io/smtpcheck/

Flags:
`

const exitHelp = `
Exit status:
  0    the session ran to QUIT (findings do not change this unless --fail-on is set)
  1    the session stopped early; the output says where and why
  2    invalid usage, target or flag value
  3    the session ran to QUIT but reported a finding listed in --fail-on
  130  interrupted

With --json, stdout holds one JSON object: the report,
{"smtpcheck_version": ...} for --version, or
{"error": {"code": ..., "message": ...}} for exit status 2. -h prints this
help on stderr only.

Progress:
  While the probe waits, stderr shows the stage and the seconds spent out of
  --timeout, then erases that line before the report. It appears only when
  stderr is a terminal: a pipe, TERM=dumb or a detected AI agent (AI_AGENT,
  AGENT, CODEX_SANDBOX and similar) gets none.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	if len(os.Args) > 1 && os.Args[1] == "mcp" {
		code := runMCP(ctx, os.Args[2:], os.Stdin, os.Stdout, os.Stderr)
		stop()
		os.Exit(code)
	}
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, useColor(os.Stdout), showProgress(isTerminal(os.Stderr), isTerminal(os.Stdout), os.Getenv))
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, color, showProgress bool) int {
	wantJSON := slices.ContainsFunc(args, isJSONFlag)
	usageErr := func(code, msg string) int {
		if wantJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]any{"error": map[string]string{"code": code, "message": msg}})
		}
		fmt.Fprintln(stderr, msg)
		return exitUsage
	}
	fs := flag.NewFlagSet("smtpcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
		fmt.Fprint(stderr, exitHelp)
	}
	var (
		p       smtpcheck.Prober
		asJSON  = fs.Bool("json", false, "print the report as JSON on stdout")
		caFile  = fs.String("cafile", "", "verify certificates against the PEM `file` instead of the system roots")
		only4   = fs.Bool("4", false, "use IPv4 only")
		only6   = fs.Bool("6", false, "use IPv6 only")
		version = fs.Bool("version", false, "print the version and exit")
		failOn  = fs.String("fail-on", "", "exit with status 3 if any of these comma-separated finding `codes` is reported (\"any\" for every code)")
	)
	fs.TextVar(&p.TLS, "tls", smtpcheck.TLSAuto, "TLS `mode`: auto, starttls, implicit or none\n(auto means implicit on port 465, starttls elsewhere)")
	fs.DurationVar(&p.Timeout, "timeout", smtpcheck.DefaultTimeout, "overall time limit for the probe")
	fs.StringVar(&p.HelloName, "helo", "", "`name` to send with EHLO (default: the local address, as in [192.0.2.10])")
	fs.StringVar(&p.ServerName, "servername", "", "`name` for SNI and the certificate check (default: the target host)")

	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return exitOK
			}
			if wantJSON {
				return usageErr("usage", "smtpcheck: "+err.Error())
			}
			return exitUsage
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if *version {
		if *asJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]string{"smtpcheck_version": smtpcheck.Version()})
			return exitOK
		}
		fmt.Fprintln(stdout, "smtpcheck", smtpcheck.Version())
		return exitOK
	}
	if len(positional) != 1 {
		return usageErr("usage", "smtpcheck: expected one target, for example: smtpcheck smtp.example.com:587 (run 'smtpcheck -h' for help)")
	}
	gate, err := parseFailOn(*failOn)
	if err != nil {
		return usageErr("usage", "smtpcheck: "+err.Error())
	}
	switch {
	case *only4 && *only6:
		return usageErr("usage", "smtpcheck: -4 and -6 cannot be combined; omit both to use either family")
	case *only4:
		p.Network = "tcp4"
	case *only6:
		p.Network = "tcp6"
	}
	if *caFile != "" {
		pool, err := loadRoots(*caFile)
		if err != nil {
			return usageErr("usage", "smtpcheck: "+err.Error())
		}
		p.RootCAs = pool
	}

	var bar *progress
	if showProgress {
		timeout := p.Timeout
		if timeout == 0 {
			timeout = smtpcheck.DefaultTimeout
		}
		bar = startProgress(stderr, timeout)
		p.Progress = bar.stage
	}
	report, err := p.Probe(ctx, positional[0])
	if bar != nil {
		bar.Stop()
	}
	if report == nil {
		code := "usage"
		switch {
		case errors.Is(err, smtpcheck.ErrInvalidTarget):
			code = "invalid_target"
		case errors.Is(err, smtpcheck.ErrInvalidConfig):
			code = "invalid_config"
		}
		return usageErr(code, err.Error())
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(stderr, "smtpcheck: encode report:", err)
			return exitFailed
		}
	} else {
		render(stdout, report, color)
	}
	switch {
	case err != nil:
		fmt.Fprintln(stderr, "smtpcheck: interrupted")
		return exitInterrupted
	case report.Failure != nil:
		return exitFailed
	}
	for _, f := range report.Findings {
		if gate["any"] || gate[f.Code] {
			return exitFindings
		}
	}
	return exitOK
}

func parseFailOn(list string) (map[smtpcheck.FindingCode]bool, error) {
	gate := map[smtpcheck.FindingCode]bool{}
	if list == "" {
		return gate, nil
	}
	known := smtpcheck.FindingCodes()
	for item := range strings.SplitSeq(list, ",") {
		code := smtpcheck.FindingCode(strings.TrimSpace(item))
		if code != "any" && !slices.Contains(known, code) {
			return nil, fmt.Errorf("--fail-on: unknown finding code %q; codes are listed at %s", code,
				"https://afluem.github.io/smtpcheck/docs/reference/findings/")
		}
		gate[code] = true
	}
	return gate, nil
}

func loadRoots(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s contains no PEM certificates", path)
	}
	return pool, nil
}

func useColor(f *os.File) bool {
	if _, ok := os.LookupEnv("NO_COLOR"); ok || os.Getenv("TERM") == "dumb" {
		return false
	}
	return isTerminal(f)
}

func formatDuration(d time.Duration) string {
	if d >= time.Second {
		return fmt.Sprintf("%.2fs", d.Seconds())
	}
	return fmt.Sprintf("%.1fms", float64(d)/float64(time.Millisecond))
}

func runMCP(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintln(stderr, "smtpcheck mcp: takes no arguments; it serves MCP over stdin and stdout")
		return exitUsage
	}
	if err := serveMCP(ctx, stdin, stdout); err != nil {
		fmt.Fprintln(stderr, "smtpcheck mcp:", err)
		return exitFailed
	}
	if ctx.Err() != nil {
		return exitInterrupted
	}
	return exitOK
}

func isJSONFlag(arg string) bool {
	name, value, hasValue := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-"), "=")
	if name != "json" || !strings.HasPrefix(arg, "-") {
		return false
	}
	if !hasValue {
		return true
	}
	on, err := strconv.ParseBool(value)
	return err == nil && on
}
