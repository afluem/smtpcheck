package smtpcheck_test

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ehloguild/smtpcheck"
	"github.com/ehloguild/smtpcheck/internal/smtptest"
)

func probeSTARTTLS(t *testing.T, cert tls.Certificate, p *smtpcheck.Prober) *smtpcheck.Report {
	t.Helper()
	srv := smtptest.NewServer(t, smtptest.Session{Cert: &cert, EHLOTLS: []string{"250-mx.test", "250 SIZE 10240000"}}.Handle)
	r := mustProbe(t, p, srv.Addr)
	if r.Failure != nil {
		t.Fatalf("Failure = %v; a bad certificate must not stop the session", r.Failure)
	}
	if r.TLS == nil {
		t.Fatal("TLS = nil; the handshake must complete so the certificate can be reported")
	}
	return r
}

func TestCertificateUntrusted(t *testing.T) {
	cert := smtptest.SelfSigned(t, smtptest.Leaf{DNSNames: []string{"mx.test"}})
	r := probeSTARTTLS(t, cert, &smtpcheck.Prober{RootCAs: x509.NewCertPool(), ServerName: "mx.test"})
	wantFindings(t, r, smtpcheck.FindingCertificateUntrusted, smtpcheck.FindingExtensionsChangedAfterTLS)
	if r.TLS.Trusted() || !r.TLS.HostnameMatches() || r.TLS.Authenticated() {
		t.Fatalf("Trusted=%v HostnameMatches=%v", r.TLS.Trusted(), r.TLS.HostnameMatches())
	}
	var ua x509.UnknownAuthorityError
	if !errors.As(r.TLS.TrustErr, &ua) {
		t.Fatalf("TrustErr = %T %v", r.TLS.TrustErr, r.TLS.TrustErr)
	}
	if !strings.Contains(r.Findings[0].Message, "configured RootCAs") {
		t.Errorf("message = %q", r.Findings[0].Message)
	}
}

func TestCertificateHostnameMismatch(t *testing.T) {
	ca := smtptest.NewCA(t)
	cert := ca.Issue(t, smtptest.Leaf{DNSNames: []string{"mx.test"}})
	r := probeSTARTTLS(t, cert, &smtpcheck.Prober{RootCAs: ca.Pool, ServerName: "other.test"})
	wantFindings(t, r, smtpcheck.FindingCertificateHostnameMismatch, smtpcheck.FindingExtensionsChangedAfterTLS)
	if !r.TLS.Trusted() || r.TLS.HostnameMatches() {
		t.Fatalf("trust and hostname must be independent: Trusted=%v HostnameMatches=%v", r.TLS.Trusted(), r.TLS.HostnameMatches())
	}
	var he x509.HostnameError
	if !errors.As(r.TLS.HostnameErr, &he) || r.TLS.Identity != "other.test" || r.TLS.ServerName != "other.test" {
		t.Fatalf("HostnameErr = %v, Identity = %q", r.TLS.HostnameErr, r.TLS.Identity)
	}
}

func TestCertificateExpiredAndMismatchedReportsBoth(t *testing.T) {
	ca := smtptest.NewCA(t)
	cert := ca.Issue(t, smtptest.Leaf{
		DNSNames:  []string{"mx.test"},
		NotBefore: time.Now().Add(-90 * 24 * time.Hour),
		NotAfter:  time.Now().Add(-3 * 24 * time.Hour),
	})
	r := probeSTARTTLS(t, cert, &smtpcheck.Prober{RootCAs: ca.Pool, ServerName: "other.test"})
	wantFindings(t, r,
		smtpcheck.FindingCertificateUntrusted,
		smtpcheck.FindingCertificateExpired,
		smtpcheck.FindingCertificateHostnameMismatch,
		smtpcheck.FindingExtensionsChangedAfterTLS)
	if msg := r.Findings[1].Message; !strings.Contains(msg, "3 days before the probe") {
		t.Errorf("expired message = %q", msg)
	}
	var ci x509.CertificateInvalidError
	if !errors.As(r.TLS.TrustErr, &ci) || ci.Reason != x509.Expired {
		t.Errorf("TrustErr = %v, want Expired", r.TLS.TrustErr)
	}
}

func TestCertificateNotYetValid(t *testing.T) {
	ca := smtptest.NewCA(t)
	cert := ca.Issue(t, smtptest.Leaf{
		DNSNames:  []string{"mx.test"},
		NotBefore: time.Now().Add(5 * 24 * time.Hour),
		NotAfter:  time.Now().Add(90 * 24 * time.Hour),
	})
	r := probeSTARTTLS(t, cert, &smtpcheck.Prober{RootCAs: ca.Pool, ServerName: "mx.test"})
	wantFindings(t, r,
		smtpcheck.FindingCertificateUntrusted,
		smtpcheck.FindingCertificateNotYetValid,
		smtpcheck.FindingExtensionsChangedAfterTLS)
}

func TestDeprecatedTLSVersion(t *testing.T) {
	ca := smtptest.NewCA(t)
	cert := ca.Issue(t, smtptest.Leaf{DNSNames: []string{"mx.test"}})
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		c.Send("220 mx")
		c.Expect("EHLO")
		c.Send("250-mx", "250 STARTTLS")
		c.Expect("STARTTLS")
		c.Send("220 go")
		if !c.StartTLSWithConfig(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10}) {
			return
		}
		c.Expect("EHLO")
		c.Send("250 mx")
		c.Expect("QUIT")
		c.Send("221 bye")
	})
	r := mustProbe(t, &smtpcheck.Prober{RootCAs: ca.Pool, ServerName: "mx.test"}, srv.Addr)
	if r.Failure != nil {
		t.Fatalf("Failure = %v", r.Failure)
	}
	if r.TLS.Version != tls.VersionTLS10 {
		t.Fatalf("Version = %s", tls.VersionName(r.TLS.Version))
	}
	wantFindings(t, r, smtpcheck.FindingTLSVersionDeprecated)
}

func TestTLSHandshakeFailure(t *testing.T) {
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		c.Send("220 mx")
		c.Expect("EHLO")
		c.Send("250-mx", "250 STARTTLS")
		c.Expect("STARTTLS")
		c.Send("220 go")
		buf := make([]byte, 1)
		if _, err := c.Read(buf); err != nil {
			return
		}
		c.Raw("this is not a TLS server hello\r\n")
		for {
			if _, err := c.ReadLine(); err != nil {
				return
			}
		}
	})
	r := mustProbe(t, &smtpcheck.Prober{}, srv.Addr)
	wantFailure(t, r, "tls", smtpcheck.FailureTLS)
	if r.TLS != nil {
		t.Fatal("TLS must be nil when the handshake failed")
	}
	if r.Extensions == nil || r.ExtensionsAfterTLS != nil {
		t.Fatal("pre-TLS extensions must survive a failed handshake")
	}
}

func TestCertificateSummary(t *testing.T) {
	ca := smtptest.NewCA(t)
	cert := ca.Issue(t, smtptest.Leaf{DNSNames: []string{"mx.test", "smtp.test"}})
	r := probeSTARTTLS(t, cert, &smtpcheck.Prober{RootCAs: ca.Pool, ServerName: "smtp.test"})
	c := r.TLS.Certificates[0]
	parsed, err := x509.ParseCertificate(c.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "CN=mx.test" || c.Issuer != "CN=smtptest CA" || len(c.SHA256) != 64 ||
		!c.NotAfter.Equal(parsed.NotAfter) || c.PublicKeyAlgorithm != "ECDSA" || c.IsCA {
		t.Fatalf("summary = %+v", c)
	}
}
