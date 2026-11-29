package smtpcheck_test

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ehloguild/smtpcheck"
	"github.com/ehloguild/smtpcheck/internal/smtptest"
)

func TestConnectTimeoutHintNamesPort25OnlyForPort25(t *testing.T) {
	hang := func(ctx context.Context, network, addr string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	for _, tc := range []struct {
		target, want, notWant string
	}{
		{"192.0.2.1:25", "outbound port 25", "SMTP host name"},
		{"192.0.2.1:587", "SMTP host name", "port 25"},
	} {
		p := &smtpcheck.Prober{Timeout: 100 * time.Millisecond, DialContext: hang}
		r := mustProbe(t, p, tc.target)
		wantFailure(t, r, "connect", smtpcheck.FailureTimeout)
		if !strings.Contains(r.Failure.Hint, tc.want) || strings.Contains(r.Failure.Hint, tc.notWant) {
			t.Errorf("%s: Hint = %q; want it to mention %q and not %q", tc.target, r.Failure.Hint, tc.want, tc.notWant)
		}
	}
}

func TestImplicitTLSHintOnlyForAHandshakeFailure(t *testing.T) {
	plaintext := smtptest.NewServer(t, smtptest.Session{}.Handle)
	r := mustProbe(t, &smtpcheck.Prober{TLS: smtpcheck.TLSImplicit, Timeout: 2 * time.Second}, plaintext.Addr)
	wantFailure(t, r, "tls", smtpcheck.FailureTLS)
	if !strings.Contains(r.Failure.Hint, "--tls starttls") {
		t.Errorf("plaintext server on implicit TLS: Hint = %q", r.Failure.Hint)
	}

	release := make(chan struct{})
	defer close(release)
	silent := smtptest.NewServer(t, func(c *smtptest.Conn) { <-release })
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	r, _ = (&smtpcheck.Prober{TLS: smtpcheck.TLSImplicit}).Probe(ctx, silent.Addr)
	wantFailure(t, r, "tls", smtpcheck.FailureCanceled)
	if r.Failure.Hint != "" {
		t.Errorf("canceled handshake: Hint = %q, want none", r.Failure.Hint)
	}
}
