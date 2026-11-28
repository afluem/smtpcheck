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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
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
	// Empty means the address literal of the local end of the connection,
	// for example "[192.0.2.10]" or "[IPv6:2001:db8::10]", as RFC 5321
	// section 4.1.4 allows for hosts without a meaningful name.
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
	// exact address that will be used.
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)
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
		t.addr = a.Unmap()
		return t, nil
	}
	if !validHostname(host) {
		return target{}, fmt.Errorf("%w: %q is not a valid host name or IP address", ErrInvalidTarget, host)
	}
	return t, nil
}

func validHostname(h string) bool {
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
			if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func validHelloName(h string) bool {
	if !strings.HasPrefix(h, "[") {
		return validHostname(h)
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
}

func (p *Prober) config(t target) (config, error) {
	cfg := config{
		timeout: p.Timeout,
		mode:    p.TLS,
		hello:   p.HelloName,
		roots:   p.RootCAs,
		network: p.Network,
		dial:    p.DialContext,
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

type session struct {
	ctx    context.Context
	cfg    config
	target target
	r      *Report
	raw    net.Conn
	conn   net.Conn
	rr     *replyReader
	used   int
	hello  string
}

func (s *session) run() {
	if !s.resolve() || !s.connect() {
		return
	}
	defer s.raw.Close()
	if dl, ok := s.ctx.Deadline(); ok {
		_ = s.raw.SetDeadline(dl)
	}
	stop := context.AfterFunc(s.ctx, func() { _ = s.raw.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	s.conn = s.raw
	if s.hello == "" {
		s.hello = addressLiteral(s.raw.LocalAddr())
	}
	if s.cfg.mode == TLSImplicit && !s.handshake() {
		return
	}
	s.rr = newReplyReader(s.conn, &s.used)
	if !s.greet() || !s.sayHello() {
		return
	}
	if s.cfg.mode == TLSStartTLS && !s.startTLS() {
		return
	}
	s.quit()
}

func (s *session) resolve() bool {
	if s.target.addr.IsValid() {
		s.r.Addresses = []netip.Addr{s.target.addr}
		return true
	}
	network := map[string]string{"tcp": "ip", "tcp4": "ip4", "tcp6": "ip6"}[s.cfg.network]
	start := time.Now()
	addrs, err := net.DefaultResolver.LookupNetIP(s.ctx, network, s.target.host)
	st := Stage{Name: StageResolve, Duration: time.Since(start)}
	if err == nil && len(addrs) == 0 {
		err = errNoAddresses
	}
	if err != nil {
		s.fail(st, err)
		return false
	}
	seen := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		a = a.Unmap()
		if !seen[a] {
			seen[a] = true
			s.r.Addresses = append(s.r.Addresses, a)
		}
	}
	s.record(st)
	return true
}

func (s *session) connect() bool {
	var last Stage
	for _, a := range s.r.Addresses {
		ap := netip.AddrPortFrom(a, s.target.port)
		start := time.Now()
		c, err := s.cfg.dial(s.ctx, s.cfg.network, ap.String())
		st := Stage{Name: StageConnect, Address: ap, Duration: time.Since(start)}
		if err == nil {
			s.record(st)
			s.raw = c
			s.r.RemoteAddr = ap
			return true
		}
		_, st.Err = s.classify(StageConnect, err)
		s.record(st)
		last = st
		if s.ctx.Err() != nil {
			break
		}
	}
	kind, err := s.classify(StageConnect, last.Err)
	s.r.Failure = &Failure{Stage: StageConnect, Kind: kind, Err: err}
	return false
}

func (s *session) handshake() bool {
	tc := tls.Client(s.raw, &tls.Config{
		ServerName:         s.cfg.sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
	})
	start := time.Now()
	err := tc.HandshakeContext(s.ctx)
	st := Stage{Name: StageTLS, Duration: time.Since(start)}
	if err != nil {
		s.fail(st, err)
		return false
	}
	s.record(st)
	s.conn = tc
	s.r.TLS = inspectTLS(tc.ConnectionState(), s.cfg.roots, s.cfg.sni, s.cfg.identity, time.Now())
	s.tlsFindings()
	return true
}

func (s *session) greet() bool {
	st, rep, err := s.exchange(StageGreeting, "")
	if rep.Lines != nil {
		s.r.Greeting = st.Reply
	}
	if err == nil {
		err = expect(rep, 220)
	}
	if err != nil {
		s.fail(st, err)
		s.quitAfterRejection(err, rep)
		return false
	}
	s.record(st)
	return true
}

func (s *session) sayHello() bool {
	st, rep, err := s.exchange(StageEHLO, "EHLO "+s.hello)
	if err == nil {
		err = expect(rep, 250)
	}
	if err == nil {
		s.record(st)
		s.r.Extensions = parseExtensions(rep)
		return true
	}
	if !isRejection(err) || rep.Code/100 != 5 {
		s.fail(st, err)
		s.quitAfterRejection(err, rep)
		return false
	}
	st.Err = err
	s.record(st)

	st, helo, err := s.exchange(StageHELO, "HELO "+s.hello)
	if err == nil {
		err = expect(helo, 250)
	}
	if err != nil {
		s.fail(st, err)
		s.quitAfterRejection(err, helo)
		return false
	}
	s.record(st)
	s.r.Extensions = &Extensions{Source: "HELO", List: []Extension{}}
	s.addFinding(FindingHELOFallbackUsed, StageHELO,
		fmt.Sprintf("EHLO was rejected with %s and HELO succeeded, so the server advertised no extensions.", quoteTrunc(rep.String())))
	return true
}

func (s *session) startTLS() bool {
	if !s.r.Extensions.Has("STARTTLS") {
		s.addFinding(FindingSTARTTLSNotAdvertised, StageEHLO,
			fmt.Sprintf("The %s reply did not advertise STARTTLS, so the session stayed in plaintext.", s.r.Extensions.Source))
		return true
	}
	st, rep, err := s.exchange(StageSTARTTLS, "STARTTLS")
	if err == nil {
		err = expect(rep, 220)
	}
	if err != nil {
		if isRejection(err) && rep.Code != 421 {
			st.Err = err
			s.record(st)
			s.addFinding(FindingSTARTTLSRejected, StageSTARTTLS,
				fmt.Sprintf("STARTTLS was advertised but the server replied %s, so the session stayed in plaintext.", quoteTrunc(rep.String())))
			return true
		}
		s.fail(st, err)
		return false
	}
	s.record(st)
	if n := s.rr.buffered(); n > 0 {
		s.addFinding(FindingDataAfterSTARTTLSReply, StageSTARTTLS,
			fmt.Sprintf("The server sent %d bytes after its STARTTLS reply and before the TLS handshake. The probe discarded them; data at this point is not protected by TLS.", n))
	}
	if !s.handshake() {
		return false
	}
	s.rr = newReplyReader(s.conn, &s.used)
	st, rep, err = s.exchange(StageEHLOTLS, "EHLO "+s.hello)
	if err == nil {
		err = expect(rep, 250)
	}
	if err != nil {
		s.fail(st, err)
		s.quitAfterRejection(err, rep)
		return false
	}
	s.record(st)
	s.r.ExtensionsAfterTLS = parseExtensions(rep)
	s.compareExtensions()
	return true
}

func (s *session) quit() {
	st, rep, err := s.exchange(StageQUIT, "QUIT")
	if err == nil {
		err = expect(rep, 221)
	}
	if err != nil {
		s.fail(st, err)
		return
	}
	s.record(st)
}

func (s *session) quitAfterRejection(err error, rep Reply) {
	if isRejection(err) && rep.Code != 421 && s.ctx.Err() == nil {
		s.quit()
	}
}

func (s *session) exchange(name StageName, cmd string) (Stage, Reply, error) {
	st := Stage{Name: name, Command: cmd}
	start := time.Now()
	if cmd != "" {
		if _, err := io.WriteString(s.conn, cmd+"\r\n"); err != nil {
			st.Duration = time.Since(start)
			return st, Reply{}, err
		}
	}
	rep, notes, err := s.rr.read()
	st.Duration = time.Since(start)
	if rep.Lines != nil {
		r := rep
		st.Reply = &r
	}
	if notes.longestLine > rfcMaxLineLength {
		s.addFinding(FindingReplyLineTooLong, name,
			fmt.Sprintf("A reply line was %d bytes; RFC 5321 section 4.5.3.1.5 allows 512 including CRLF.", notes.longestLine))
	}
	if notes.bareLF {
		s.addFinding(FindingBareLFLineEnding, name, "A reply line ended with LF instead of CRLF (RFC 5321 section 2.3.8).")
	}
	return st, rep, err
}

func (s *session) record(st Stage) { s.r.Stages = append(s.r.Stages, st) }

func (s *session) fail(st Stage, err error) {
	kind, err := s.classify(st.Name, err)
	st.Err = err
	s.record(st)
	if s.r.Failure == nil {
		s.r.Failure = &Failure{Stage: st.Name, Kind: kind, Err: err}
	}
}

func (s *session) addFinding(code FindingCode, stage StageName, msg string) {
	for _, f := range s.r.Findings {
		if f.Code == code && f.Stage == stage {
			return
		}
	}
	s.r.Findings = append(s.r.Findings, Finding{Code: code, Stage: stage, Message: msg})
}

type rejectedError struct{ reply Reply }

func (e *rejectedError) Error() string { return "server replied " + quoteTrunc(e.reply.String()) }

func expect(rep Reply, code int) error {
	switch {
	case rep.Code == code:
		return nil
	case rep.Code >= 400:
		return &rejectedError{rep}
	}
	return protocolErrorf("expected reply code %d, got %s", code, quoteTrunc(rep.String()))
}

func isRejection(err error) bool {
	var re *rejectedError
	return errors.As(err, &re)
}

type timeoutError struct{ d time.Duration }

func (e *timeoutError) Error() string {
	return fmt.Sprintf("no response within the %v probe timeout", e.d)
}
func (e *timeoutError) Timeout() bool { return true }
func (e *timeoutError) Unwrap() error { return errProbeTimeout }

func (s *session) classify(stage StageName, err error) (FailureKind, error) {
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() && s.ctx.Err() == nil {
		if dl, ok := s.ctx.Deadline(); ok && !time.Now().Before(dl) {
			<-s.ctx.Done()
		}
	}
	if s.ctx.Err() != nil {
		cause := context.Cause(s.ctx)
		if errors.Is(cause, errProbeTimeout) {
			return FailureTimeout, &timeoutError{s.cfg.timeout}
		}
		return FailureCanceled, cause
	}
	var (
		dnsErr *net.DNSError
		perr   *protocolError
		terr   *timeoutError
	)
	switch {
	case errors.As(err, &terr):
		return FailureTimeout, err
	case isRejection(err):
		return FailureRejected, err
	case errors.As(err, &perr):
		return FailureProtocol, err
	case errors.Is(err, errLineTooLong), errors.Is(err, errTooManyLines), errors.Is(err, errSessionTooLarge):
		return FailureLimit, err
	case errors.As(err, &dnsErr), errors.Is(err, errNoAddresses):
		return FailureDNS, err
	case errors.Is(err, syscall.ECONNREFUSED):
		return FailureRefused, err
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return FailureUnreachable, err
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET),
		errors.Is(err, syscall.EPIPE), errors.Is(err, syscall.ECONNABORTED):
		return FailureClosed, err
	case errors.Is(err, syscall.EMFILE), errors.Is(err, syscall.ENFILE), errors.Is(err, syscall.ENOBUFS),
		errors.Is(err, syscall.EADDRNOTAVAIL):
		return FailureLocal, err
	case errors.As(err, &nerr) && nerr.Timeout():
		return FailureTimeout, err
	case stage == StageTLS:
		return FailureTLS, err
	}
	return FailureNetwork, err
}

func addressLiteral(a net.Addr) string {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return "[127.0.0.1]"
	}
	ip := ap.Addr().Unmap().WithZone("")
	if ip.Is4() {
		return "[" + ip.String() + "]"
	}
	return "[IPv6:" + ip.String() + "]"
}

func (s *session) tlsFindings() {
	t := s.r.TLS
	if t.TrustErr != nil {
		roots := "system roots"
		if s.cfg.roots != nil {
			roots = "configured RootCAs"
		}
		s.addFinding(FindingCertificateUntrusted, StageTLS,
			fmt.Sprintf("The certificate chain did not verify against the %s: %v", roots, t.TrustErr))
	}
	now := time.Now()
	for _, c := range t.Certificates {
		switch {
		case now.After(c.NotAfter):
			s.addFindingAlways(FindingCertificateExpired, StageTLS,
				fmt.Sprintf("The certificate %q expired at %s, %s before the probe.", c.Subject, c.NotAfter.Format(time.RFC3339), humanDuration(now.Sub(c.NotAfter))))
		case now.Before(c.NotBefore):
			s.addFindingAlways(FindingCertificateNotYetValid, StageTLS,
				fmt.Sprintf("The certificate %q is not valid until %s, %s after the probe.", c.Subject, c.NotBefore.Format(time.RFC3339), humanDuration(c.NotBefore.Sub(now))))
		}
	}
	if t.HostnameErr != nil {
		s.addFinding(FindingCertificateHostnameMismatch, StageTLS,
			fmt.Sprintf("The certificate is not valid for %s: %v", t.Identity, t.HostnameErr))
	}
	if t.Version < tls.VersionTLS12 {
		s.addFinding(FindingTLSVersionDeprecated, StageTLS,
			fmt.Sprintf("The server negotiated %s although TLS 1.3 was offered; RFC 8996 deprecates TLS 1.0 and 1.1.", tls.VersionName(t.Version)))
	}
}

func (s *session) addFindingAlways(code FindingCode, stage StageName, msg string) {
	s.r.Findings = append(s.r.Findings, Finding{Code: code, Stage: stage, Message: msg})
}

func (s *session) compareExtensions() {
	index := func(e *Extensions) map[string]string {
		m := make(map[string]string, len(e.List))
		for _, x := range e.List {
			if x.Keyword == "STARTTLS" {
				continue
			}
			if _, dup := m[x.Keyword]; !dup {
				m[x.Keyword] = strings.Join(x.Params, " ")
			}
		}
		return m
	}
	before, after := index(s.r.Extensions), index(s.r.ExtensionsAfterTLS)
	var added, removed, changed []string
	for _, x := range s.r.ExtensionsAfterTLS.List {
		p, ok := before[x.Keyword]
		switch {
		case x.Keyword == "STARTTLS":
		case !ok:
			added = appendUnique(added, strings.TrimSpace(x.Keyword+" "+after[x.Keyword]))
		case p != after[x.Keyword]:
			changed = appendUnique(changed, fmt.Sprintf("%s (%q -> %q)", x.Keyword, p, after[x.Keyword]))
		}
	}
	for _, x := range s.r.Extensions.List {
		if _, ok := after[x.Keyword]; !ok && x.Keyword != "STARTTLS" {
			removed = appendUnique(removed, x.Keyword)
		}
	}
	var parts []string
	if len(added) > 0 {
		parts = append(parts, "added "+strings.Join(added, ", "))
	}
	if len(removed) > 0 {
		parts = append(parts, "removed "+strings.Join(removed, ", "))
	}
	if len(changed) > 0 {
		parts = append(parts, "changed "+strings.Join(changed, ", "))
	}
	if len(parts) > 0 {
		s.addFinding(FindingExtensionsChangedAfterTLS, StageEHLOTLS,
			"After TLS the server "+strings.Join(parts, "; ")+".")
	}
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func humanDuration(d time.Duration) string {
	switch days := int(d.Hours() / 24); {
	case days >= 2:
		return strconv.Itoa(days) + " days"
	case d >= time.Hour:
		return strconv.Itoa(int(d.Hours())) + " hours"
	default:
		return d.Round(time.Second).String()
	}
}
