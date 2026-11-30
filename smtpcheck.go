// Package smtpcheck inspects an SMTP endpoint without sending mail and reports
// what it observed.
//
// A probe connects to one host and port, reads the greeting, sends EHLO,
// upgrades to TLS when configured, sends EHLO again over TLS, and ends with
// QUIT. Every step is recorded as a [Stage] with its reply and duration. The
// [Report] keeps whatever was observed even when the session fails partway.
//
//	report, err := smtpcheck.Probe(ctx, "smtp.example.com:587")
//	if err != nil {
//		return err // invalid target or configuration, or ctx ended
//	}
//	if report.Failure != nil {
//		fmt.Println("stopped at", report.Failure.Stage, report.Failure.Kind)
//	}
//	fmt.Println(report.TLS.Authenticated(), report.Supports("SMTPUTF8"))
//
// A probe sends EHLO or HELO, STARTTLS and QUIT and nothing else: no MAIL,
// RCPT, AUTH, VRFY or EXPN. Apart from resolving the target name, it makes
// no other network requests, retries nothing and follows no server-supplied
// destination. Certificate verification against the system roots is
// delegated to the operating system on macOS and Windows, which may itself
// fetch intermediates or revocation data; set [Prober.RootCAs] to verify in
// pure Go without network access.
package smtpcheck

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultTimeout bounds a whole probe when [Prober.Timeout] is zero.
const DefaultTimeout = 30 * time.Second

var (
	// ErrInvalidTarget is returned, wrapped, when the target passed to Probe
	// cannot be probed as given. The message says how to fix it.
	ErrInvalidTarget = errors.New("smtpcheck: invalid target")

	// ErrInvalidConfig is returned, wrapped, when a Prober field holds an
	// invalid value.
	ErrInvalidConfig = errors.New("smtpcheck: invalid configuration")
)

var (
	errProbeTimeout  = errors.New("probe timeout expired")
	errNoCertificate = errors.New("server presented no certificate")
	errNoAddresses   = errors.New("name resolved to no addresses")
	errNoHelloName   = errors.New("no EHLO name")
)

// TLSMode selects how a probe uses TLS.
type TLSMode int

const (
	// TLSAuto uses TLSImplicit on port 465, the port RFC 8314 assigns to
	// implicit TLS, and TLSStartTLS on every other port.
	TLSAuto TLSMode = iota

	// TLSStartTLS starts in plaintext and upgrades with STARTTLS if the
	// server advertises it. If it does not, or rejects the command, the
	// session continues in plaintext and a Finding records it.
	TLSStartTLS

	// TLSImplicit negotiates TLS immediately after connecting, before the
	// greeting.
	TLSImplicit

	// TLSNone never negotiates TLS, even if STARTTLS is advertised.
	TLSNone
)

var tlsModeNames = [...]string{"auto", "starttls", "implicit", "none"}

// String returns the mode's name: "auto", "starttls", "implicit" or "none".
func (m TLSMode) String() string {
	if m >= 0 && int(m) < len(tlsModeNames) {
		return tlsModeNames[m]
	}
	return "TLSMode(" + strconv.Itoa(int(m)) + ")"
}

// MarshalText encodes the mode as "auto", "starttls", "implicit" or "none".
func (m TLSMode) MarshalText() ([]byte, error) {
	if m < 0 || int(m) >= len(tlsModeNames) {
		return nil, fmt.Errorf("smtpcheck: unknown TLS mode %d", int(m))
	}
	return []byte(m.String()), nil
}

// UnmarshalText decodes "auto", "starttls", "implicit" or "none", ignoring
// case. It allows a TLSMode to be used with flag.TextVar.
func (m *TLSMode) UnmarshalText(text []byte) error {
	for i, name := range tlsModeNames {
		if strings.EqualFold(string(text), name) {
			*m = TLSMode(i)
			return nil
		}
	}
	return fmt.Errorf("unknown TLS mode %q: use auto, starttls, implicit or none", text)
}

// Prober holds the settings for probes. The zero value is ready to use and
// matches the package-level [Probe]. A Prober is not modified by Probe and
// is safe for concurrent use.
type Prober struct {
	// Timeout bounds the whole probe, from name resolution to QUIT. Zero
	// means DefaultTimeout. Expiry is reported as a Failure of kind
	// FailureTimeout, not as an error.
	Timeout time.Duration

	// TLS selects how TLS is used. The zero value is TLSAuto.
	TLS TLSMode

	// HelloName is the domain or address literal sent with EHLO and HELO.
	// A domain is letters, digits and hyphens. Empty means the address
	// literal of the local end of the connection, for example
	// "[192.0.2.10]" or "[IPv6:2001:db8::10]", as RFC 5321 section 4.1.4
	// allows with EHLO for hosts without a meaningful name; HELO, sent only
	// after a 5xx EHLO reply, carries it too, although the HELO grammar
	// allows only a domain. When that
	// local address is not an IP address and port, as with a proxy or a
	// net.Pipe from DialContext, the probe sends QUIT instead of EHLO and
	// stops with FailureLocal; set HelloName in that case.
	HelloName string

	// ServerName is the name sent as SNI and the identity the certificate
	// is checked against. Empty means the target host. Set it when probing
	// an IP address that should present a certificate for a name.
	ServerName string

	// RootCAs are the trust anchors for certificate verification. Nil means
	// the system roots.
	RootCAs *x509.CertPool

	// Network is "tcp" (the default, both IPv4 and IPv6), "tcp4" or "tcp6".
	Network string

	// DialContext opens the TCP connection. Nil means a net.Dialer. It is
	// called with Network and a resolved "ip:port", once per address until
	// one succeeds, so a dialer that enforces an address policy sees the
	// exact address that will be used. When several addresses remain, each
	// attempt gets an equal share of the remaining time, at least 2s, so an
	// address that drops packets cannot starve the next one. The context
	// passed in ends with the attempt; the returned connection must not
	// depend on it.
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)

	// Resolver resolves the target name. Nil means net.DefaultResolver.
	// Set it to query specific DNS servers through Resolver.Dial.
	Resolver *net.Resolver

	// Progress, if set, is called each time a stage starts, so a caller
	// can show what the probe is waiting for. subject is what the stage
	// acts on: the host for StageResolve, the "ip:port" being dialed for
	// StageConnect (once per address tried), the TLS server name for
	// StageTLS, the command sent for the SMTP stages ("EHLO [192.0.2.10]"),
	// and empty for StageGreeting. It runs on the goroutine that called
	// Probe, which waits for it to return.
	Progress func(stage StageName, subject string)
}

// Probe probes target with the default settings. See [Prober.Probe].
func Probe(ctx context.Context, target string) (*Report, error) {
	var p Prober
	return p.Probe(ctx, target)
}

// Probe runs one SMTP session against target, given as "host:port", and
// reports what happened.
//
// The returned error is non-nil only when the problem is on the caller's
// side:
//
//   - The target or the Prober is invalid. The Report is nil and the error
//     wraps ErrInvalidTarget or ErrInvalidConfig.
//   - ctx was canceled or its deadline passed before the session ended.
//     The Report holds the partial evidence and the error wraps the
//     context's cause.
//
// Everything the remote endpoint does, including not answering within
// Timeout, is evidence: it is described by the Report's stages and Failure,
// and the error is nil.
func (p *Prober) Probe(ctx context.Context, target string) (*Report, error) {
	t, err := parseTarget(target)
	if err != nil {
		return nil, err
	}
	cfg, err := p.config(t)
	if err != nil {
		return nil, err
	}
	report := &Report{
		Target:   target,
		Mode:     cfg.mode,
		Start:    time.Now(),
		Stages:   []Stage{},
		Findings: []Finding{},
	}
	pctx, cancel := context.WithTimeoutCause(ctx, cfg.timeout, errProbeTimeout)
	defer cancel()
	s := &session{ctx: pctx, cfg: cfg, target: t, r: report, hello: cfg.hello}
	s.run()
	report.Duration = time.Since(report.Start)
	if report.Failure != nil {
		report.Failure.Hint = failureHint(report)
	}
	if report.Failure != nil && report.Failure.Kind == FailureCanceled {
		return report, fmt.Errorf("smtpcheck: probe of %s stopped at %s: %w", target, report.Failure.Stage, report.Failure.Err)
	}
	return report, nil
}

type target struct {
	host string
	port uint16
	addr netip.Addr
}

func parseTarget(s string) (target, error) {
	const example = "use host:port, for example smtp.example.com:587"
	if s == "" {
		return target{}, fmt.Errorf("%w: target is empty; %s", ErrInvalidTarget, example)
	}
	if strings.Contains(s, "://") {
		return target{}, fmt.Errorf("%w: %q looks like a URL; %s", ErrInvalidTarget, s, example)
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		var ae *net.AddrError
		switch {
		case errors.As(err, &ae) && strings.Contains(ae.Err, "missing port"):
			h := strings.Trim(s, "[]")
			if a, perr := netip.ParseAddr(h); perr == nil && a.Is6() {
				h = "[" + h + "]"
			}
			return target{}, fmt.Errorf("%w: %q has no port; add one: %s:25 for MX, %s:587 for submission, %s:465 for implicit TLS",
				ErrInvalidTarget, s, h, h, h)
		case errors.As(err, &ae) && strings.Contains(ae.Err, "too many colons"):
			return target{}, fmt.Errorf("%w: %q: put an IPv6 address in brackets, for example [2001:db8::1]:25", ErrInvalidTarget, s)
		}
		return target{}, fmt.Errorf("%w: %q: %s", ErrInvalidTarget, s, example)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return target{}, fmt.Errorf("%w: port %q is not a number from 1 to 65535", ErrInvalidTarget, portStr)
	}
	t := target{host: host, port: uint16(port)}
	if a, err := netip.ParseAddr(host); err == nil {
		if !validZone(a.Zone()) {
			return target{}, fmt.Errorf("%w: the IPv6 zone in %q may hold only letters, digits, '.', '_' and '-'", ErrInvalidTarget, host)
		}
		t.addr = a.Unmap()
		return t, nil
	}
	if !validHostname(host) {
		return target{}, fmt.Errorf("%w: %q is not a valid host name or IP address", ErrInvalidTarget, host)
	}
	return t, nil
}

func validHostname(h string) bool { return validLabels(h, true) }

func validLabels(h string, underscore bool) bool {
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for label := range strings.SplitSeq(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_' && underscore) {
				return false
			}
		}
	}
	return true
}

func validZone(z string) bool {
	if len(z) > 64 {
		return false
	}
	for i := 0; i < len(z); i++ {
		c := z[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func validHelloName(h string) bool {
	if !strings.HasPrefix(h, "[") {
		return validLabels(h, false)
	}
	if !strings.HasSuffix(h, "]") {
		return false
	}
	inner := h[1 : len(h)-1]
	if v6, ok := strings.CutPrefix(inner, "IPv6:"); ok {
		a, err := netip.ParseAddr(v6)
		return err == nil && a.Is6() && a.Zone() == ""
	}
	a, err := netip.ParseAddr(inner)
	return err == nil && a.Is4()
}

type config struct {
	timeout  time.Duration
	mode     TLSMode
	hello    string
	sni      string
	identity string
	roots    *x509.CertPool
	network  string
	dial     func(ctx context.Context, network, address string) (net.Conn, error)
	resolver *net.Resolver
	progress func(stage StageName, subject string)
}

func (p *Prober) config(t target) (config, error) {
	cfg := config{
		timeout:  p.Timeout,
		mode:     p.TLS,
		hello:    p.HelloName,
		roots:    p.RootCAs,
		network:  p.Network,
		dial:     p.DialContext,
		progress: p.Progress,
	}
	cfg.resolver = p.Resolver
	if cfg.resolver == nil {
		cfg.resolver = net.DefaultResolver
	}
	if cfg.timeout < 0 {
		return config{}, fmt.Errorf("%w: Timeout is negative (%v)", ErrInvalidConfig, cfg.timeout)
	}
	if cfg.timeout == 0 {
		cfg.timeout = DefaultTimeout
	}
	switch cfg.mode {
	case TLSAuto:
		cfg.mode = TLSStartTLS
		if t.port == 465 {
			cfg.mode = TLSImplicit
		}
	case TLSStartTLS, TLSImplicit, TLSNone:
	default:
		return config{}, fmt.Errorf("%w: unknown TLS mode %d", ErrInvalidConfig, int(cfg.mode))
	}
	if cfg.hello != "" && !validHelloName(cfg.hello) {
		return config{}, fmt.Errorf("%w: HelloName %q is not a domain or an address literal such as [192.0.2.1]", ErrInvalidConfig, cfg.hello)
	}
	switch cfg.network {
	case "":
		cfg.network = "tcp"
	case "tcp":
	case "tcp4":
		if t.addr.IsValid() && !t.addr.Is4() {
			return config{}, fmt.Errorf("%w: %s is an IPv6 address but Network is tcp4", ErrInvalidTarget, t.addr)
		}
	case "tcp6":
		if t.addr.Is4() {
			return config{}, fmt.Errorf("%w: %s is an IPv4 address but Network is tcp6", ErrInvalidTarget, t.addr)
		}
	default:
		return config{}, fmt.Errorf("%w: Network %q is not tcp, tcp4 or tcp6", ErrInvalidConfig, cfg.network)
	}
	if cfg.dial == nil {
		var d net.Dialer
		cfg.dial = d.DialContext
	}
	name := p.ServerName
	if name == "" {
		name = t.host
	} else if _, err := netip.ParseAddr(name); err != nil && !validHostname(name) {
		return config{}, fmt.Errorf("%w: ServerName %q is not a valid host name or IP address", ErrInvalidConfig, name)
	}
	name = strings.TrimSuffix(name, ".")
	if a, err := netip.ParseAddr(name); err == nil {
		cfg.identity = a.WithZone("").String()
	} else {
		cfg.identity = name
		cfg.sni = name
	}
	return cfg, nil
}

const modulePath = "github.com/ehloguild/smtpcheck"

var buildVersion string

var moduleVersion = sync.OnceValue(func() string {
	if buildVersion != "" {
		return buildVersion
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "(unknown)"
	}
	if info.Main.Path == modulePath && info.Main.Version != "" {
		return info.Main.Version
	}
	for _, d := range info.Deps {
		if d.Path == modulePath {
			if d.Replace != nil && d.Replace.Version != "" {
				return d.Replace.Version
			}
			return d.Version
		}
	}
	return "(devel)"
})

// Version returns the version of the smtpcheck module in the running binary,
// for example "v0.1.0", or "(devel)" for a build from a local checkout. It is
// emitted as "smtpcheck_version" in the JSON report.
func Version() string { return moduleVersion() }
