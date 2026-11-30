package smtpcheck

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ehloguild/smtpcheck/internal/reply"
)

type session struct {
	ctx    context.Context
	cfg    config
	target target
	r      *Report
	raw    net.Conn
	conn   net.Conn
	rr     *reply.Reader
	used   int
	hello  string
}

func (s *session) run() {
	if !s.resolve() || !s.connect() {
		return
	}
	s.conn = s.raw
	defer func() { _ = s.conn.Close() }()
	if dl, ok := s.ctx.Deadline(); ok {
		_ = s.raw.SetDeadline(dl)
	}
	stop := context.AfterFunc(s.ctx, func() { _ = s.raw.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	if s.hello == "" {
		s.hello, _ = addressLiteral(s.raw.LocalAddr())
	}
	if s.cfg.mode == TLSImplicit && !s.handshake() {
		return
	}
	s.rr = reply.NewReader(s.conn, &s.used)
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
	s.progress(StageResolve, s.target.host)
	start := time.Now()
	addrs, err := s.cfg.resolver.LookupNetIP(s.ctx, network, s.target.host)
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
	for i, a := range s.r.Addresses {
		ap := netip.AddrPortFrom(a, s.target.port)
		actx, cancel := s.attemptContext(len(s.r.Addresses) - i)
		s.progress(StageConnect, ap.String())
		start := time.Now()
		c, err := s.cfg.dial(actx, s.cfg.network, ap.String())
		cancel()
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

const minAttemptBudget = 2 * time.Second

func (s *session) attemptContext(remaining int) (context.Context, context.CancelFunc) {
	dl, ok := s.ctx.Deadline()
	if !ok || remaining <= 1 {
		return context.WithCancel(s.ctx)
	}
	left := time.Until(dl)
	budget := max(left/time.Duration(remaining), min(minAttemptBudget, left))
	return context.WithTimeout(s.ctx, budget)
}

var probeCipherSuites = func() []uint16 {
	var ids []uint16
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, c := range list {
			ids = append(ids, c.ID)
		}
	}
	return ids
}()

func (s *session) handshake() bool {
	tc := tls.Client(s.raw, &tls.Config{
		ServerName:         s.cfg.sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       probeCipherSuites,
	})
	s.progress(StageTLS, s.cfg.identity)
	start := time.Now()
	err := tc.HandshakeContext(s.ctx)
	st := Stage{Name: StageTLS, Duration: time.Since(start)}
	if err != nil {
		s.fail(st, err)
		return false
	}
	s.record(st)
	s.conn = tc
	now := time.Now()
	s.r.TLS = inspectTLS(tc.ConnectionState(), s.cfg.roots, s.cfg.sni, s.cfg.identity, now)
	s.tlsFindings(now)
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
	if s.hello == "" {
		s.fail(Stage{Name: StageEHLO}, fmt.Errorf("%w: the connection's local address %q is not an IP address and port; set HelloName", errNoHelloName, s.raw.LocalAddr().String()))
		s.quit()
		return false
	}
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
		fmt.Sprintf("EHLO was rejected with %s and HELO succeeded, so the server advertised no extensions.", reply.Quote(rep.String())))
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
				fmt.Sprintf("STARTTLS was advertised but the server replied %s, so the session stayed in plaintext.", reply.Quote(rep.String())))
			return true
		}
		s.fail(st, err)
		return false
	}
	s.record(st)
	if n := s.rr.Buffered(); n > 0 {
		s.addFinding(FindingDataAfterSTARTTLSReply, StageSTARTTLS,
			fmt.Sprintf("The server sent at least %d bytes after its STARTTLS reply and before the TLS handshake. The probe discarded them; data at this point is not protected by TLS.", n))
	}
	if !s.handshake() {
		var rh tls.RecordHeaderError
		if f := s.r.Failure; f != nil && errors.As(f.Err, &rh) {
			s.addFinding(FindingDataAfterSTARTTLSReply, StageSTARTTLS,
				fmt.Sprintf("The server sent %s after its STARTTLS reply where the TLS handshake should start, so the handshake failed; data at this point is not protected by TLS.", reply.Quote(string(rh.RecordHeader[:]))))
		}
		return false
	}
	s.rr = reply.NewReader(s.conn, &s.used)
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
	if s.r.ExtensionsAfterTLS.Has("STARTTLS") {
		s.addFinding(FindingSTARTTLSAdvertisedAfterTLS, StageEHLOTLS,
			"The EHLO reply over TLS advertised STARTTLS again; RFC 3207 section 4.2 says a server must not return it after the TLS handshake.")
	}
	return true
}

func (s *session) quit() {
	st, rep, err := s.exchange(StageQUIT, "QUIT")
	if err == nil && rep.Code/100 != 2 {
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
	s.progress(name, cmd)
	start := time.Now()
	if cmd != "" {
		if _, err := io.WriteString(s.conn, cmd+"\r\n"); err != nil {
			st.Duration = time.Since(start)
			return st, Reply{}, err
		}
	}
	raw, notes, err := s.rr.Read()
	rep := Reply(raw)
	st.Duration = time.Since(start)
	if rep.Lines != nil {
		r := rep
		st.Reply = &r
	}
	if notes.LongestLine > reply.RFCMaxLineLength {
		s.addFinding(FindingReplyLineTooLong, name,
			fmt.Sprintf("A reply line was %d bytes; RFC 5321 section 4.5.3.1.5 allows 512 including CRLF.", notes.LongestLine))
	}
	if notes.BareLF {
		s.addFinding(FindingBareLFLineEnding, name, "A reply line ended with LF instead of CRLF (RFC 5321 section 2.3.8).")
	}
	if notes.BareCR {
		s.addFinding(FindingBareCRInReply, name, "A reply line contained a CR that is not part of CRLF (RFC 5321 section 2.3.8).")
	}
	return st, rep, err
}

func (s *session) record(st Stage) { s.r.Stages = append(s.r.Stages, st) }

func (s *session) progress(stage StageName, subject string) {
	if s.cfg.progress != nil {
		s.cfg.progress(stage, subject)
	}
}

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

type rejectedError struct{ rep Reply }

func (e *rejectedError) Error() string { return "server replied " + reply.Quote(e.rep.String()) }

func expect(rep Reply, code int) error {
	switch {
	case rep.Code == code:
		return nil
	case rep.Code >= 400:
		return &rejectedError{rep}
	}
	return reply.Errorf("expected reply code %d, got %s", code, reply.Quote(rep.String()))
}

func isRejection(err error) bool {
	var re *rejectedError
	return errors.As(err, &re)
}

type timeoutError struct {
	d   time.Duration
	err error
}

func (e *timeoutError) Error() string {
	return fmt.Sprintf("no response within the %v probe timeout", e.d)
}
func (e *timeoutError) Timeout() bool { return true }
func (e *timeoutError) Unwrap() []error {
	if e.err == nil {
		return []error{errProbeTimeout}
	}
	return []error{errProbeTimeout, e.err}
}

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
			return FailureTimeout, &timeoutError{s.cfg.timeout, err}
		}
		if ctxErr := s.ctx.Err(); !errors.Is(cause, ctxErr) {
			cause = fmt.Errorf("%w: %w", ctxErr, cause)
		}
		return FailureCanceled, cause
	}
	var (
		dnsErr *net.DNSError
		perr   *reply.ProtocolError
		terr   *timeoutError
	)
	switch {
	case errors.As(err, &terr):
		return FailureTimeout, err
	case isRejection(err):
		return FailureRejected, err
	case errors.As(err, &perr):
		return FailureProtocol, err
	case errors.Is(err, reply.ErrLineTooLong), errors.Is(err, reply.ErrTooManyLines), errors.Is(err, reply.ErrSessionTooLarge):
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
	case errors.Is(err, errNoHelloName), errors.Is(err, syscall.EMFILE), errors.Is(err, syscall.ENFILE), errors.Is(err, syscall.ENOBUFS),
		errors.Is(err, syscall.EADDRNOTAVAIL):
		return FailureLocal, err
	case errors.As(err, &nerr) && nerr.Timeout():
		return FailureTimeout, err
	case stage == StageTLS:
		return FailureTLS, err
	}
	return FailureNetwork, err
}

func addressLiteral(a net.Addr) (string, bool) {
	if a == nil {
		return "", false
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return "", false
	}
	ip := ap.Addr().Unmap().WithZone("")
	if ip.Is4() {
		return "[" + ip.String() + "]", true
	}
	return "[IPv6:" + ip.String() + "]", true
}

func (s *session) tlsFindings(now time.Time) {
	t := s.r.TLS
	if t.TrustErr != nil {
		roots := "system roots"
		if s.cfg.roots != nil {
			roots = "configured RootCAs"
		}
		s.addFinding(FindingCertificateUntrusted, StageTLS,
			fmt.Sprintf("The certificate chain did not verify against the %s: %v", roots, t.TrustErr))
	}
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
