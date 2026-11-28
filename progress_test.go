package smtpcheck_test

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"testing"

	"github.com/ehloguild/smtpcheck"
	"github.com/ehloguild/smtpcheck/internal/smtptest"
)

func TestProgressReportsEachStageAsItStarts(t *testing.T) {
	cert := smtptest.SelfSigned(t, smtptest.Leaf{DNSNames: []string{"mx.test"}})
	srv := smtptest.NewServer(t, smtptest.Session{Cert: &cert}.Handle)
	_, port, _ := net.SplitHostPort(srv.Addr)
	type call struct {
		stage   smtpcheck.StageName
		subject string
	}
	var got []call
	p := &smtpcheck.Prober{
		Resolver: smtptest.Resolver(map[string][]netip.Addr{"mx.test.": {netip.MustParseAddr("127.0.0.1")}}),
		Progress: func(stage smtpcheck.StageName, subject string) { got = append(got, call{stage, subject}) },
	}
	r := mustProbe(t, p, "mx.test:"+port)
	if r.Failure != nil {
		t.Fatalf("Failure = %v", r.Failure)
	}
	want := []call{
		{smtpcheck.StageResolve, "mx.test"},
		{smtpcheck.StageConnect, "127.0.0.1:" + port},
		{smtpcheck.StageGreeting, ""},
		{smtpcheck.StageEHLO, "EHLO [127.0.0.1]"},
		{smtpcheck.StageSTARTTLS, "STARTTLS"},
		{smtpcheck.StageTLS, "mx.test"},
		{smtpcheck.StageEHLOTLS, "EHLO [127.0.0.1]"},
		{smtpcheck.StageQUIT, "QUIT"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("Progress calls =\n%v\nwant\n%v", got, want)
	}
}

func TestProgressOncePerConnectAttempt(t *testing.T) {
	var connects []string
	p := &smtpcheck.Prober{
		Resolver: twoAddresses,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, syscall.ECONNREFUSED
		},
		Progress: func(stage smtpcheck.StageName, subject string) {
			if stage == smtpcheck.StageConnect {
				connects = append(connects, subject)
			}
		},
	}
	mustProbe(t, p, "mx.test:25")
	if len(connects) != 2 {
		t.Fatalf("connect progress = %v; want one call per address", connects)
	}
}
