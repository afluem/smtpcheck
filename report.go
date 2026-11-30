package smtpcheck

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"
)

// ReportSchemaVersion is the version of the JSON format produced by
// Report.MarshalJSON, emitted as "schema_version". It changes only when a
// field is removed or changes meaning; new fields do not change it.
const ReportSchemaVersion = 1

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

// Err returns Failure as an error, or nil if the session ran to QUIT. Use it
// instead of returning Failure directly: a nil *Failure stored in an error
// interface is not a nil error.
func (r *Report) Err() error {
	if r.Failure == nil {
		return nil
	}
	return r.Failure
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
//
// After a completed STARTTLS handshake, the extensions from before it are
// never used (RFC 3207 section 4.2): when the EHLO over TLS failed,
// Supports is false for every keyword.
func (r *Report) Supports(keyword string) bool {
	if r.ExtensionsAfterTLS != nil || (r.TLS != nil && r.Mode == TLSStartTLS) {
		return r.ExtensionsAfterTLS.Has(keyword)
	}
	return r.Extensions.Has(keyword)
}

// Reply is one SMTP reply as the server sent it.
//
// Lines holds the text of every line in order, without the reply code, the
// separator or the line ending. A reply of only "250" has one empty line.
type Reply struct {
	// Code is the three-digit reply code, for example 250.
	Code int `json:"code"`

	// Enhanced is the RFC 3463 enhanced status code at the start of the
	// first line, for example "5.7.1", or empty if the line has none or its
	// class digit does not match Code.
	Enhanced string `json:"enhanced_code,omitempty"`

	// Lines is the text of each reply line.
	Lines []string `json:"lines"`
}

// Text returns the reply lines joined by newlines. It returns an empty string
// for a nil Reply.
func (r *Reply) Text() string {
	if r == nil {
		return ""
	}
	return strings.Join(r.Lines, "\n")
}

// String returns the reply code and its first line, such as
// "250 smtp.example.com".
func (r *Reply) String() string {
	if r == nil {
		return ""
	}
	if len(r.Lines) == 0 || r.Lines[0] == "" {
		return fmt.Sprintf("%d", r.Code)
	}
	return fmt.Sprintf("%d %s", r.Code, r.Lines[0])
}

// StageName identifies a step of the session.
type StageName string

// Stages of a session, in the order they can occur.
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
// case-insensitively in ASCII: an EHLO keyword is ASCII letters, digits and
// hyphens (RFC 5321 section 4.1.1.1).
func (e *Extensions) Get(keyword string) (Extension, bool) {
	if e == nil {
		return Extension{}, false
	}
	keyword = asciiUpper(keyword)
	for _, x := range e.List {
		if x.Keyword == keyword {
			return x, true
		}
	}
	return Extension{}, false
}

func asciiUpper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'a' <= c && c <= 'z' {
			b[i] = c - ('a' - 'A')
		}
	}
	return string(b)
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
		x := Extension{Keyword: asciiUpper(fields[0])}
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

// Failure describes the error that stopped a session.
type Failure struct {
	// Stage is the stage that failed.
	Stage StageName

	// Kind classifies the error.
	Kind FailureKind

	// Err is the underlying error. It supports errors.Is and errors.As, for
	// example with *net.OpError or *tls.AlertError.
	Err error

	// Hint suggests what to check next, in one or two sentences, or is
	// empty. It is guidance derived from Stage, Kind and the probe's
	// settings, not an observation.
	Hint string
}

// Error formats the failure as "stage: kind: error".
func (f *Failure) Error() string {
	msg := "unknown error"
	if f.Err != nil {
		msg = f.Err.Error()
	}
	return string(f.Stage) + ": " + string(f.Kind) + ": " + msg
}

// Unwrap returns Err, so errors.Is and errors.As see the underlying error.
func (f *Failure) Unwrap() error { return f.Err }

func millis(d time.Duration) float64 {
	return math.Round(float64(d)/float64(time.Microsecond)) / 1000
}

func errString(err error) *string {
	if err == nil {
		return nil
	}
	s := err.Error()
	return &s
}

func addrPortString(ap netip.AddrPort) string {
	if !ap.IsValid() {
		return ""
	}
	return ap.String()
}

// MarshalJSON encodes the report in the documented smtpcheck JSON format.
// Durations are milliseconds, errors are strings, and fields for stages that
// were not reached are null.
func (r Report) MarshalJSON() ([]byte, error) {
	addrs := r.Addresses
	if addrs == nil {
		addrs = []netip.Addr{}
	}
	stages := r.Stages
	if stages == nil {
		stages = []Stage{}
	}
	findings := r.Findings
	if findings == nil {
		findings = []Finding{}
	}
	return json.Marshal(struct {
		SchemaVersion      int          `json:"schema_version"`
		Version            string       `json:"smtpcheck_version"`
		Target             string       `json:"target"`
		Mode               TLSMode      `json:"mode"`
		Addresses          []netip.Addr `json:"addresses"`
		RemoteAddr         string       `json:"remote_address"`
		Start              time.Time    `json:"start"`
		DurationMS         float64      `json:"duration_ms"`
		Stages             []Stage      `json:"stages"`
		Greeting           *Reply       `json:"greeting"`
		Extensions         *Extensions  `json:"extensions"`
		ExtensionsAfterTLS *Extensions  `json:"extensions_after_tls"`
		TLS                *TLS         `json:"tls"`
		Findings           []Finding    `json:"findings"`
		Failure            *Failure     `json:"failure"`
	}{
		ReportSchemaVersion, Version(), r.Target, r.Mode, addrs, addrPortString(r.RemoteAddr), r.Start, millis(r.Duration),
		stages, r.Greeting, r.Extensions, r.ExtensionsAfterTLS, r.TLS, findings, r.Failure,
	})
}

// MarshalJSON encodes the stage with its duration in milliseconds and its
// error as a string.
func (s Stage) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Name       StageName `json:"name"`
		Address    string    `json:"address,omitempty"`
		Command    string    `json:"command,omitempty"`
		Reply      *Reply    `json:"reply,omitempty"`
		DurationMS float64   `json:"duration_ms"`
		Error      *string   `json:"error,omitempty"`
	}{s.Name, addrPortString(s.Address), s.Command, s.Reply, millis(s.Duration), errString(s.Err)})
}

// MarshalJSON encodes the extensions as {"source": ..., "list": [...]}.
func (e Extensions) MarshalJSON() ([]byte, error) {
	list := e.List
	if list == nil {
		list = []Extension{}
	}
	return json.Marshal(struct {
		Source string      `json:"source"`
		List   []Extension `json:"list"`
	}{e.Source, list})
}

// MarshalJSON encodes the TLS state with version and cipher suite names and
// the verification results as booleans plus error strings.
func (t TLS) MarshalJSON() ([]byte, error) {
	certs := t.Certificates
	if certs == nil {
		certs = []Certificate{}
	}
	return json.Marshal(struct {
		Version         string        `json:"version"`
		CipherSuite     string        `json:"cipher_suite"`
		ServerName      string        `json:"server_name"`
		Identity        string        `json:"identity"`
		Authenticated   bool          `json:"authenticated"`
		Trusted         bool          `json:"trusted"`
		TrustError      *string       `json:"trust_error"`
		HostnameMatches bool          `json:"hostname_matches"`
		HostnameError   *string       `json:"hostname_error"`
		Certificates    []Certificate `json:"certificates"`
	}{
		tls.VersionName(t.Version), tls.CipherSuiteName(t.CipherSuite), t.ServerName, t.Identity,
		t.TrustErr == nil && t.HostnameErr == nil, t.TrustErr == nil, errString(t.TrustErr),
		t.HostnameErr == nil, errString(t.HostnameErr), certs,
	})
}

// MarshalJSON encodes the failure with its stage, kind, error text, hint and
// documentation link.
func (f Failure) MarshalJSON() ([]byte, error) {
	msg := ""
	if f.Err != nil {
		msg = f.Err.Error()
	}
	return json.Marshal(struct {
		Stage  StageName   `json:"stage"`
		Kind   FailureKind `json:"kind"`
		Error  string      `json:"error"`
		Hint   string      `json:"hint"`
		DocURL string      `json:"doc_url"`
	}{f.Stage, f.Kind, msg, f.Hint, f.Kind.DocURL()})
}

// MarshalJSON encodes the finding with its documentation link.
func (f Finding) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Code    FindingCode `json:"code"`
		Stage   StageName   `json:"stage"`
		Message string      `json:"message"`
		DocURL  string      `json:"doc_url"`
	}{f.Code, f.Stage, f.Message, f.Code.DocURL()})
}
