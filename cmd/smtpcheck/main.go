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
	"runtime/debug"
	"syscall"
	"time"

	"github.com/ehloguild/smtpcheck"
)

const (
	exitOK          = 0
	exitFailed      = 1
	exitUsage       = 2
	exitInterrupted = 130
)

const usage = `Usage: smtpcheck [flags] host:port

Inspect an SMTP endpoint without sending mail: greeting, EHLO extensions,
STARTTLS or implicit TLS, the certificate, and the time each stage took.

Examples:
  smtpcheck smtp.example.com:587
  smtpcheck mx.example.com:25 --json
  smtpcheck smtp.example.com:465 --tls implicit

Flags:
`

const exitHelp = `
Exit status:
  0    the session ran to QUIT (findings do not change this)
  1    the session stopped early; the output says where and why
  2    invalid usage, target or flag value
  130  interrupted
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, useColor(os.Stdout))
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, color bool) int {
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
			return exitUsage
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if *version {
		fmt.Fprintln(stdout, "smtpcheck", buildVersion())
		return exitOK
	}
	if len(positional) != 1 {
		fmt.Fprintln(stderr, "smtpcheck: expected one target, for example: smtpcheck smtp.example.com:587")
		fmt.Fprintln(stderr, "Run 'smtpcheck -h' for help.")
		return exitUsage
	}
	switch {
	case *only4 && *only6:
		fmt.Fprintln(stderr, "smtpcheck: -4 and -6 cannot be combined; omit both to use either family")
		return exitUsage
	case *only4:
		p.Network = "tcp4"
	case *only6:
		p.Network = "tcp6"
	}
	if *caFile != "" {
		pool, err := loadRoots(*caFile)
		if err != nil {
			fmt.Fprintln(stderr, "smtpcheck:", err)
			return exitUsage
		}
		p.RootCAs = pool
	}

	report, err := p.Probe(ctx, positional[0])
	if report == nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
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
	return exitOK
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

func buildVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "(devel)"
}

func useColor(f *os.File) bool {
	if _, ok := os.LookupEnv("NO_COLOR"); ok || os.Getenv("TERM") == "dumb" {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func formatDuration(d time.Duration) string {
	if d >= time.Second {
		return fmt.Sprintf("%.2fs", d.Seconds())
	}
	return fmt.Sprintf("%.1fms", float64(d)/float64(time.Millisecond))
}
