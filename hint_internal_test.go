package smtpcheck

import (
	"errors"
	"net"
	"strings"
	"testing"
)

func TestFailureHintSeparatesDNSResults(t *testing.T) {
	for _, tc := range []struct {
		err  *net.DNSError
		want string
	}{
		{&net.DNSError{Err: "no such host", Name: "missing.example.com", IsNotFound: true}, "MX record"},
		{&net.DNSError{Err: "server misbehaving", Name: "mx.example.com", IsTemporary: true}, "resolver failed"},
		{&net.DNSError{Err: "i/o timeout", Name: "mx.example.com", IsTimeout: true}, "resolver failed"},
	} {
		r := &Report{Failure: &Failure{Stage: StageResolve, Kind: FailureDNS, Err: tc.err}}
		if got := failureHint(r); !strings.Contains(got, tc.want) {
			t.Errorf("%v: hint %q does not contain %q", tc.err, got, tc.want)
		}
	}
}

func TestFailureHintForATLSAlertDoesNotSuggestPlaintext(t *testing.T) {
	alert := &net.OpError{Op: "remote error", Err: errors.New("tls: handshake failure")}
	r := &Report{Mode: TLSImplicit, Failure: &Failure{Stage: StageTLS, Kind: FailureTLS, Err: alert}}
	got := failureHint(r)
	if !strings.Contains(got, "speaks TLS") || strings.Contains(got, "--tls starttls") {
		t.Errorf("hint for a TLS alert = %q", got)
	}
	notTLS := &Report{Mode: TLSImplicit, Failure: &Failure{Stage: StageTLS, Kind: FailureTLS, Err: errors.New("tls: first record does not look like a TLS handshake")}}
	if got := failureHint(notTLS); !strings.Contains(got, "--tls starttls") {
		t.Errorf("hint for a plaintext reply on implicit TLS = %q", got)
	}
}
