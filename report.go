package smtpcheck

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/netip"
	"strings"
	"time"
)

// Report is the evidence collected by one probe.
//
// A Report describes what happened, in the order it happened. It never
// claims more than was observed: a nil pointer field means the stage that
// would fill it was not reached, not that the server lacks the feature.
type Report struct {
	// Target is the target exactly as passed to Probe.
	Target string

	// Mode is the transport the probe used. It is never TLSAuto.
	Mode TLSMode

	// Addresses are the IP addresses the target resolved to, in the order
	// they were tried. For an IP literal target it holds that address.
	Addresses []netip.Addr

	// RemoteAddr is the address of the connection the session ran on. It is
	// the zero value if no connection was established.
	RemoteAddr netip.AddrPort

	// Start is when the probe started.
	Start time.Time

	// Duration is the time from Start until the probe returned.
	Duration time.Duration

	// Stages lists every stage that was attempted, in order. A stage that
	// is absent was not attempted. Each address tried adds a connect stage.
	Stages []Stage

	// Greeting is the server's greeting, or nil if none was read.
	Greeting *Reply

	// Extensions are the extensions from the first EHLO, or an empty list
	// with Source "HELO" after a HELO fallback. It is nil if neither
	// command succeeded, which means the extensions are unknown.
	Extensions *Extensions

	// ExtensionsAfterTLS are the extensions from the EHLO sent after
	// STARTTLS, or nil if that EHLO did not succeed. Under implicit TLS
	// the only EHLO already runs over TLS and is reported in Extensions.
	ExtensionsAfterTLS *Extensions

	// TLS describes the negotiated TLS session, or is nil if no handshake
	// completed.
	TLS *TLS

	// Findings are observations worth attention, derived from the stages.
	// They carry no severity; whether one matters is the caller's decision.
	Findings []Finding

	// Failure describes the error that stopped the session before QUIT
	// completed. It is nil if every planned stage ran. A server that
	// rejects EHLO (followed by a successful HELO) or STARTTLS does not
	// cause a Failure; see the stage's Err and Findings instead.
	Failure *Failure
}

// Stage returns the last attempted stage with the given name, or nil if no
// such stage was attempted.
func (r *Report) Stage(name StageName) *Stage {
	for i := len(r.Stages) - 1; i >= 0; i-- {
		if r.Stages[i].Name == name {
			return &r.Stages[i]
		}
	}
	return nil
}

// Supports reports whether the last successful EHLO of the session advertised
// keyword, compared case-insensitively. It prefers ExtensionsAfterTLS over
// Extensions. A false result does not distinguish an absent extension from
// an unknown one; check the Extensions fields for that.
func (r *Report) Supports(keyword string) bool {
	if r.ExtensionsAfterTLS != nil {
		return r.ExtensionsAfterTLS.Has(keyword)
	}
	return r.Extensions.Has(keyword)
}

// StageName identifies a step of the session.
type StageName string

const (
	StageResolve  StageName = "resolve"
	StageConnect  StageName = "connect"
	StageTLS      StageName = "tls"
	StageGreeting StageName = "greeting"
	StageEHLO     StageName = "ehlo"
	StageHELO     StageName = "helo"
	StageSTARTTLS StageName = "starttls"
	StageEHLOTLS  StageName = "ehlo_tls"
	StageQUIT     StageName = "quit"
)

// Stage is one attempted step of the session.
type Stage struct {
	// Name identifies the step.
	Name StageName

	// Address is the address dialed by a connect stage. It is the zero
	// value for every other stage.
	Address netip.AddrPort

	// Command is the line sent to the server, without CRLF, or empty for
	// stages that send no SMTP command.
	Command string

	// Reply is the reply read in this stage, or nil if none was read. After
	// a malformed or oversized reply it holds the lines read before the
	// error.
	Reply *Reply

	// Duration is the time the stage took, measured with a monotonic clock.
	// For SMTP commands it spans writing the command and reading the reply.
	Duration time.Duration

	// Err is nil if the stage succeeded. A rejected command sets Err even
	// when the session continues, as with an EHLO rejection followed by
	// HELO.
	Err error
}

// Extensions is the list of service extensions a server advertised.
type Extensions struct {
	// Source is "EHLO" or "HELO". A HELO reply advertises no extensions,
	// so List is empty.
	Source string

	// List holds the extensions in the order advertised, including unknown
	// and duplicate keywords.
	List []Extension
}

// Extension is one advertised service extension.
type Extension struct {
	// Keyword is the extension keyword in upper case, for example "SIZE".
	Keyword string `json:"keyword"`

	// Params are the space-separated parameters exactly as sent.
	Params []string `json:"params,omitempty"`
}

// Has reports whether keyword was advertised, compared case-insensitively.
// It returns false for a nil Extensions.
func (e *Extensions) Has(keyword string) bool {
	_, ok := e.Get(keyword)
	return ok
}

// Get returns the first extension advertised with keyword, compared
// case-insensitively.
func (e *Extensions) Get(keyword string) (Extension, bool) {
	if e == nil {
		return Extension{}, false
	}
	for _, x := range e.List {
		if strings.EqualFold(x.Keyword, keyword) {
			return x, true
		}
	}
	return Extension{}, false
}

// Size returns the maximum message size in bytes from the SIZE extension
// (RFC 1870). A size of 0 means the server declared no fixed limit. The
// result is false if SIZE was not advertised or its parameter is not a
// decimal number.
func (e *Extensions) Size() (int64, bool) {
	x, ok := e.Get("SIZE")
	if !ok {
		return 0, false
	}
	if len(x.Params) == 0 {
		return 0, true
	}
	var n int64
	for _, c := range x.Params[0] {
		if c < '0' || c > '9' || n > (1<<62)/10 {
			return 0, false
		}
		n = n*10 + int64(c-'0')
	}
	return n, true
}

// AuthMechanisms returns the SASL mechanisms from the AUTH extension
// (RFC 4954) in upper case, or nil if AUTH was not advertised.
func (e *Extensions) AuthMechanisms() []string {
	x, ok := e.Get("AUTH")
	if !ok {
		return nil
	}
	mechs := make([]string, len(x.Params))
	for i, p := range x.Params {
		mechs[i] = strings.ToUpper(p)
	}
	return mechs
}

func parseExtensions(rep Reply) *Extensions {
	ext := &Extensions{Source: "EHLO", List: []Extension{}}
	for _, line := range rep.Lines[1:] {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		x := Extension{Keyword: strings.ToUpper(fields[0])}
		if len(fields) > 1 {
			x.Params = fields[1:]
		}
		ext.List = append(ext.List, x)
	}
	return ext
}

// TLS describes a completed TLS handshake and the certificate checks the
// probe ran on it.
//
// A completed handshake means the session was encrypted. It does not mean
// the server was authenticated: the probe accepts any certificate so that it
// can report on it, and records the outcome of verification in TrustErr and
// HostnameErr.
type TLS struct {
	// Version is the negotiated protocol version, for example
	// tls.VersionTLS13. Use tls.VersionName for display.
	Version uint16

	// CipherSuite is the negotiated cipher suite. Use tls.CipherSuiteName
	// for display.
	CipherSuite uint16

	// ServerName is the SNI value sent, or empty if none was sent (Go sends
	// no SNI for IP addresses).
	ServerName string

	// Identity is the name or address the certificate was checked against.
	Identity string

	// Certificates is the chain as the server presented it, leaf first.
	Certificates []Certificate

	// TrustErr is nil if the chain verified against the configured roots
	// (Prober.RootCAs, or the system roots), for server authentication, at
	// the time of the handshake. It ignores the hostname.
	TrustErr error

	// HostnameErr is nil if the leaf certificate is valid for Identity. It
	// ignores trust and validity dates.
	HostnameErr error
}

// Trusted reports whether the chain verified. It returns false for a nil TLS.
func (t *TLS) Trusted() bool { return t != nil && t.TrustErr == nil }

// HostnameMatches reports whether the leaf certificate is valid for Identity.
// It returns false for a nil TLS.
func (t *TLS) HostnameMatches() bool { return t != nil && t.HostnameErr == nil }

// Authenticated reports whether the chain verified and the leaf matches
// Identity: the checks a strict TLS client would require. It returns false
// for a nil TLS.
func (t *TLS) Authenticated() bool { return t.Trusted() && t.HostnameMatches() }

// Certificate summarizes one certificate presented by the server. Raw holds
// the DER encoding; parse it with x509.ParseCertificate for anything else.
type Certificate struct {
	Subject            string       `json:"subject"`
	Issuer             string       `json:"issuer"`
	SerialNumber       string       `json:"serial_number"`
	NotBefore          time.Time    `json:"not_before"`
	NotAfter           time.Time    `json:"not_after"`
	DNSNames           []string     `json:"dns_names,omitempty"`
	IPAddresses        []netip.Addr `json:"ip_addresses,omitempty"`
	IsCA               bool         `json:"is_ca"`
	PublicKeyAlgorithm string       `json:"public_key_algorithm"`
	SignatureAlgorithm string       `json:"signature_algorithm"`
	SHA256             string       `json:"sha256"`
	Raw                []byte       `json:"der"`
}

func summarizeCertificate(c *x509.Certificate) Certificate {
	sum := sha256.Sum256(c.Raw)
	out := Certificate{
		Subject:            c.Subject.String(),
		Issuer:             c.Issuer.String(),
		SerialNumber:       hex.EncodeToString(c.SerialNumber.Bytes()),
		NotBefore:          c.NotBefore.UTC(),
		NotAfter:           c.NotAfter.UTC(),
		DNSNames:           c.DNSNames,
		IsCA:               c.IsCA,
		PublicKeyAlgorithm: c.PublicKeyAlgorithm.String(),
		SignatureAlgorithm: c.SignatureAlgorithm.String(),
		SHA256:             hex.EncodeToString(sum[:]),
		Raw:                c.Raw,
	}
	for _, ip := range c.IPAddresses {
		if a, ok := netip.AddrFromSlice(ip); ok {
			out.IPAddresses = append(out.IPAddresses, a.Unmap())
		}
	}
	return out
}

func inspectTLS(cs tls.ConnectionState, roots *x509.CertPool, sni, identity string, now time.Time) *TLS {
	t := &TLS{
		Version:     cs.Version,
		CipherSuite: cs.CipherSuite,
		ServerName:  sni,
		Identity:    identity,
	}
	if len(cs.PeerCertificates) == 0 {
		t.TrustErr = errNoCertificate
		t.HostnameErr = errNoCertificate
		return t
	}
	intermediates := x509.NewCertPool()
	for _, c := range cs.PeerCertificates {
		t.Certificates = append(t.Certificates, summarizeCertificate(c))
	}
	for _, c := range cs.PeerCertificates[1:] {
		intermediates.AddCert(c)
	}
	leaf := cs.PeerCertificates[0]
	_, t.TrustErr = leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
	})
	t.HostnameErr = leaf.VerifyHostname(identity)
	return t
}

// FindingCode identifies a kind of finding. Codes are stable across releases.
type FindingCode string

const (
	// FindingHELOFallbackUsed: EHLO got a 5xx reply and HELO succeeded, so
	// the server advertised no extensions.
	FindingHELOFallbackUsed FindingCode = "helo_fallback_used"

	// FindingSTARTTLSNotAdvertised: the probe was set to use STARTTLS and
	// the EHLO reply did not advertise it. The session stayed in plaintext.
	FindingSTARTTLSNotAdvertised FindingCode = "starttls_not_advertised"

	// FindingSTARTTLSRejected: the server advertised STARTTLS and then
	// rejected the command. The session stayed in plaintext.
	FindingSTARTTLSRejected FindingCode = "starttls_rejected"

	// FindingDataAfterSTARTTLSReply: bytes arrived after the STARTTLS reply
	// and before the TLS handshake. The probe discarded them. Such bytes
	// are not protected by TLS (STARTTLS response injection).
	FindingDataAfterSTARTTLSReply FindingCode = "data_after_starttls_reply"

	// FindingExtensionsChangedAfterTLS: the extensions after STARTTLS
	// differ from those before it, ignoring STARTTLS itself.
	FindingExtensionsChangedAfterTLS FindingCode = "extensions_changed_after_tls"

	// FindingCertificateUntrusted: the chain did not verify against the
	// configured roots.
	FindingCertificateUntrusted FindingCode = "certificate_untrusted"

	// FindingCertificateExpired: a presented certificate was past its
	// NotAfter time at the handshake.
	FindingCertificateExpired FindingCode = "certificate_expired"

	// FindingCertificateNotYetValid: a presented certificate was before its
	// NotBefore time at the handshake.
	FindingCertificateNotYetValid FindingCode = "certificate_not_yet_valid"

	// FindingCertificateHostnameMismatch: the leaf certificate is not valid
	// for the identity the probe checked.
	FindingCertificateHostnameMismatch FindingCode = "certificate_hostname_mismatch"

	// FindingTLSVersionDeprecated: the server negotiated TLS 1.0 or 1.1,
	// which RFC 8996 deprecates, although the probe offered TLS 1.3.
	FindingTLSVersionDeprecated FindingCode = "tls_version_deprecated"

	// FindingReplyLineTooLong: a reply line exceeded the 512 bytes that
	// RFC 5321 section 4.5.3.1.5 allows, but stayed within the probe's
	// 4096-byte limit.
	FindingReplyLineTooLong FindingCode = "reply_line_too_long"

	// FindingBareLFLineEnding: a reply line ended with LF instead of CRLF.
	FindingBareLFLineEnding FindingCode = "bare_lf_line_ending"
)

// Finding is one observation worth attention, with the stage it came from and
// a human-readable explanation that includes the evidence.
type Finding struct {
	Code    FindingCode `json:"code"`
	Stage   StageName   `json:"stage"`
	Message string      `json:"message"`
}

// FailureKind classifies the error that stopped a session.
type FailureKind string

const (
	// FailureDNS: the target name did not resolve.
	FailureDNS FailureKind = "dns"

	// FailureRefused: the remote host refused the TCP connection.
	FailureRefused FailureKind = "refused"

	// FailureUnreachable: no route to the remote host or network. The
	// cause can be local routing as well as the remote side.
	FailureUnreachable FailureKind = "unreachable"

	// FailureTimeout: the probe's Timeout expired. It means no answer
	// arrived in time, not that the server is down.
	FailureTimeout FailureKind = "timeout"

	// FailureCanceled: the caller's context was canceled or its deadline
	// passed. Probe also returns the context's error.
	FailureCanceled FailureKind = "canceled"

	// FailureClosed: the connection was closed or reset by the peer or a
	// device in between.
	FailureClosed FailureKind = "closed"

	// FailureRejected: the server replied with a 4xx or 5xx code where the
	// session could not continue.
	FailureRejected FailureKind = "rejected"

	// FailureProtocol: the server sent something that is not valid SMTP at
	// that point of the session.
	FailureProtocol FailureKind = "protocol"

	// FailureLimit: a reply exceeded one of the probe's size limits: 4096
	// bytes per line, 128 lines per reply, 64 KiB per session.
	FailureLimit FailureKind = "limit"

	// FailureTLS: the TLS handshake failed for a reason other than a
	// timeout or a closed connection.
	FailureTLS FailureKind = "tls"

	// FailureLocal: a resource on the probing host was exhausted, such as
	// file descriptors or ephemeral ports.
	FailureLocal FailureKind = "local"

	// FailureNetwork: any other network error.
	FailureNetwork FailureKind = "network"
)

// Failure describes the error that stopped a session.
type Failure struct {
	// Stage is the stage that failed.
	Stage StageName

	// Kind classifies the error.
	Kind FailureKind

	// Err is the underlying error. It supports errors.Is and errors.As, for
	// example with *net.OpError or *tls.AlertError.
	Err error
}

func (f *Failure) Error() string {
	return string(f.Stage) + ": " + string(f.Kind) + ": " + f.Err.Error()
}

func (f *Failure) Unwrap() error { return f.Err }
