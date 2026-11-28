package smtpcheck

import (
	"crypto/tls"
	"encoding/json"
	"math"
	"net/netip"
	"time"
)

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
