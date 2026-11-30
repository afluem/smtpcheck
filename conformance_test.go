package smtpcheck_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/ehloguild/smtpcheck"
	"github.com/ehloguild/smtpcheck/internal/smtptest"
)

func TestSupportsDiscardsPreTLSExtensionsAfterHandshake(t *testing.T) {
	cert := smtptest.NewCA(t).Issue(t, smtptest.Leaf{DNSNames: []string{"mx.test"}})
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		c.Send("220 mx.test")
		c.Expect("EHLO")
		c.Send("250-mx.test", "250-PIPELINING", "250-AUTH PLAIN", "250 STARTTLS")
		c.Expect("STARTTLS")
		c.Send("220 go")
		if !c.StartTLS(cert) {
			return
		}
		c.Expect("EHLO")
		c.Send("421 4.3.2 shutting down")
	})
	r := mustProbe(t, &smtpcheck.Prober{}, srv.Addr)
	wantFailure(t, r, "ehlo_tls", smtpcheck.FailureRejected)
	if r.TLS == nil {
		t.Fatal("TLS = nil; the handshake completed")
	}
	for _, kw := range []string{"PIPELINING", "AUTH", "STARTTLS"} {
		if r.Supports(kw) {
			t.Errorf("Supports(%q) = true; RFC 3207 section 4.2 discards what was learned before TLS", kw)
		}
	}
	if !r.Extensions.Has("AUTH") {
		t.Error("Extensions must still record the plaintext EHLO reply")
	}
}

func TestQUITAcceptsAnyPositiveReply(t *testing.T) {
	for _, quit := range []string{"221 2.0.0 Bye", "250 2.0.0 Bye", "200 Bye"} {
		srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
			c.Send("220 mx.test")
			c.Expect("EHLO")
			c.Send("250 mx.test")
			c.Expect("QUIT")
			c.Send(quit)
		})
		r := mustProbe(t, &smtpcheck.Prober{TLS: smtpcheck.TLSNone}, srv.Addr)
		if r.Failure != nil {
			t.Errorf("QUIT answered %q: Failure = %v; RFC 5321 section 3.8 asks only for a positive reply", quit, r.Failure)
		}
	}
}

func TestNonASCIIKeywordIsNotSTARTTLS(t *testing.T) {
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		c.Send("220 mx.test")
		c.Expect("EHLO")
		c.Send("250-mx.test", "250 ſTARTTLS")
		c.Expect("QUIT")
		c.Send("221 bye")
	})
	r := mustProbe(t, &smtpcheck.Prober{}, srv.Addr)
	if r.Failure != nil {
		t.Fatalf("Failure = %v; the probe must not send STARTTLS for a non-ASCII keyword", r.Failure)
	}
	if r.Extensions.Has("STARTTLS") || r.Supports("STARTTLS") {
		t.Error("U+017F folded into STARTTLS; EHLO keywords are ASCII (RFC 5321 section 4.1.1.1)")
	}
	wantFindings(t, r, smtpcheck.FindingSTARTTLSNotAdvertised)
}

func TestTLSSessionEndsWithCloseNotify(t *testing.T) {
	cert := smtptest.NewCA(t).Issue(t, smtptest.Leaf{DNSNames: []string{"mx.test"}})
	after := make(chan error, 1)
	srv := smtptest.NewTLSServer(t, cert, func(c *smtptest.Conn) {
		c.Send("220 mx.test")
		c.Expect("EHLO")
		c.Send("250 mx.test")
		c.Expect("QUIT")
		c.Send("221 bye")
		_, err := c.Read(make([]byte, 1))
		after <- err
	})
	r := mustProbe(t, &smtpcheck.Prober{TLS: smtpcheck.TLSImplicit}, srv.Addr)
	if r.Failure != nil {
		t.Fatalf("Failure = %v", r.Failure)
	}
	select {
	case err := <-after:
		if !errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("server read after QUIT = %v; want io.EOF from a close_notify alert (RFC 8446 section 6.1)", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server saw neither close_notify nor a closed connection")
	}
}

func TestBareCRInReplyIsAFinding(t *testing.T) {
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		c.Send("220 mx.test\rESMTP")
		c.Expect("EHLO")
		c.Send("250 mx.test")
		c.Expect("QUIT")
		c.Send("221 bye")
	})
	r := mustProbe(t, &smtpcheck.Prober{TLS: smtpcheck.TLSNone}, srv.Addr)
	wantFindings(t, r, smtpcheck.FindingBareCRInReply)
}

func TestSTARTTLSAdvertisedAfterTLSIsAFinding(t *testing.T) {
	cert := smtptest.NewCA(t).Issue(t, smtptest.Leaf{DNSNames: []string{"mx.test"}})
	srv := smtptest.NewServer(t, smtptest.Session{Cert: &cert, EHLOTLS: []string{"250-mx.test", "250-PIPELINING", "250-SIZE 10240000", "250 STARTTLS"}}.Handle)
	r := mustProbe(t, &smtpcheck.Prober{}, srv.Addr)
	if r.Failure != nil {
		t.Fatalf("Failure = %v", r.Failure)
	}
	wantFindings(t, r, smtpcheck.FindingCertificateUntrusted, smtpcheck.FindingCertificateHostnameMismatch, smtpcheck.FindingSTARTTLSAdvertisedAfterTLS)
}

func TestDataAfterSTARTTLSReplyCountIsALowerBound(t *testing.T) {
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		c.Send("220 mx.test")
		c.Expect("EHLO")
		c.Send("250-mx.test", "250 STARTTLS")
		c.Expect("STARTTLS")
		c.Raw("220 go\r\n" + strings.Repeat("250 injected\r\n", 600))
		_, _ = c.Read(make([]byte, 1))
	})
	r := mustProbe(t, &smtpcheck.Prober{Timeout: 3 * time.Second}, srv.Addr)
	for _, f := range r.Findings {
		if f.Code == smtpcheck.FindingDataAfterSTARTTLSReply {
			if !strings.Contains(f.Message, "at least") {
				t.Errorf("message %q states an exact count; the buffer caps what the probe can see", f.Message)
			}
			return
		}
	}
	t.Fatalf("no %s finding in %v", smtpcheck.FindingDataAfterSTARTTLSReply, r.Findings)
}

func TestCancelWithCauseStillWrapsContextCanceled(t *testing.T) {
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		_, _ = c.Read(make([]byte, 1))
	})
	cause := errors.New("sibling probe failed")
	ctx, cancel := context.WithCancelCause(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel(cause)
	}()
	r, err := (&smtpcheck.Prober{Timeout: 5 * time.Second}).Probe(ctx, srv.Addr)
	if r == nil || r.Failure == nil || r.Failure.Kind != smtpcheck.FailureCanceled {
		t.Fatalf("report = %+v", r)
	}
	if !errors.Is(err, context.Canceled) || !errors.Is(err, cause) {
		t.Errorf("err = %v; want both context.Canceled and the cause", err)
	}
}
