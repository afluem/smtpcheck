package smtpcheck_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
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

func rsaCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mx.test"}, DNSNames: []string{"mx.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestLegacyRSAKeyExchangeIsReported(t *testing.T) {
	cert := rsaCertificate(t)
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		c.Send("220 mx")
		c.Expect("EHLO")
		c.Send("250-mx", "250 STARTTLS")
		c.Expect("STARTTLS")
		c.Send("220 go")
		if !c.StartTLSWithConfig(&tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS10, MaxVersion: tls.VersionTLS10,
			CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
		}) {
			return
		}
		c.Expect("EHLO")
		c.Send("250 mx")
		c.Expect("QUIT")
		c.Send("221 bye")
	})
	r := mustProbe(t, &smtpcheck.Prober{ServerName: "mx.test"}, srv.Addr)
	if r.Failure != nil {
		t.Fatalf("Failure = %v; a TLS 1.0 server with RSA key exchange must be described, not fail the handshake", r.Failure)
	}
	if !hasFinding(r, smtpcheck.FindingTLSVersionDeprecated) {
		t.Errorf("findings = %v, want %s", r.Findings, smtpcheck.FindingTLSVersionDeprecated)
	}
}

func TestLateDataAfterSTARTTLSReply(t *testing.T) {
	cert := smtptest.SelfSigned(t, smtptest.Leaf{DNSNames: []string{"mx.test"}})
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		c.Send("220 mx")
		c.Expect("EHLO")
		c.Send("250-mx", "250 STARTTLS")
		c.Expect("STARTTLS")
		c.Send("220 go")
		time.Sleep(50 * time.Millisecond)
		c.Raw("250 INJECTED\r\n")
		c.StartTLS(cert)
	})
	r := mustProbe(t, &smtpcheck.Prober{ServerName: "mx.test"}, srv.Addr)
	wantFailure(t, r, "tls", smtpcheck.FailureTLS)
	if !hasFinding(r, smtpcheck.FindingDataAfterSTARTTLSReply) {
		t.Errorf("findings = %v, want %s for data that arrived after the 220", r.Findings, smtpcheck.FindingDataAfterSTARTTLSReply)
	}
}

func hasFinding(r *smtpcheck.Report, code smtpcheck.FindingCode) bool {
	for _, f := range r.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func TestIntermediatesFromTheServerAreUsed(t *testing.T) {
	root := smtptest.NewCA(t)
	cert := root.Intermediate(t).Issue(t, smtptest.Leaf{DNSNames: []string{"mx.test"}})
	r := probeSTARTTLS(t, cert, &smtpcheck.Prober{RootCAs: root.Pool, ServerName: "mx.test"})
	if hasFinding(r, smtpcheck.FindingCertificateUntrusted) || !r.TLS.Authenticated() {
		t.Errorf("findings = %v; a chain the server sends with its intermediate must verify", r.Findings)
	}
	if n := len(r.TLS.Certificates); n != 2 {
		t.Errorf("TLS.Certificates has %d entries, want the leaf and the intermediate", n)
	}
}
