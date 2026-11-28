package smtpcheck_test

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ehloguild/smtpcheck"
	"github.com/ehloguild/smtpcheck/internal/smtptest"
)

func stageNames(r *smtpcheck.Report) []smtpcheck.StageName {
	names := make([]smtpcheck.StageName, len(r.Stages))
	for i, s := range r.Stages {
		names[i] = s.Name
	}
	return names
}

func findingCodes(r *smtpcheck.Report) []smtpcheck.FindingCode {
	codes := []smtpcheck.FindingCode{}
	for _, f := range r.Findings {
		codes = append(codes, f.Code)
	}
	return codes
}

func mustProbe(t *testing.T, p *smtpcheck.Prober, target string) *smtpcheck.Report {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := p.Probe(ctx, target)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	return r
}

func wantStages(t *testing.T, r *smtpcheck.Report, want ...smtpcheck.StageName) {
	t.Helper()
	if got := stageNames(r); !reflect.DeepEqual(got, want) {
		t.Fatalf("stages = %v, want %v", got, want)
	}
}

func wantFindings(t *testing.T, r *smtpcheck.Report, want ...smtpcheck.FindingCode) {
	t.Helper()
	if want == nil {
		want = []smtpcheck.FindingCode{}
	}
	if got := findingCodes(r); !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %v, want %v\n%+v", got, want, r.Findings)
	}
}

func wantFailure(t *testing.T, r *smtpcheck.Report, stage smtpcheck.StageName, kind smtpcheck.FailureKind) {
	t.Helper()
	if r.Failure == nil {
		t.Fatalf("Failure = nil, want %s/%s", stage, kind)
	}
	if r.Failure.Stage != stage || r.Failure.Kind != kind {
		t.Fatalf("Failure = %s/%s (%v), want %s/%s", r.Failure.Stage, r.Failure.Kind, r.Failure.Err, stage, kind)
	}
}

func TestSTARTTLSTrusted(t *testing.T) {
	ca := smtptest.NewCA(t)
	cert := ca.Issue(t, smtptest.Leaf{DNSNames: []string{"mx.test"}})
	srv := smtptest.NewServer(t, smtptest.Session{Cert: &cert}.Handle)

	p := &smtpcheck.Prober{RootCAs: ca.Pool, ServerName: "mx.test"}
	r := mustProbe(t, p, srv.Addr)

	if r.Failure != nil {
		t.Fatalf("Failure = %v", r.Failure)
	}
	wantStages(t, r, "connect", "greeting", "ehlo", "starttls", "tls", "ehlo_tls", "quit")
	wantFindings(t, r, smtpcheck.FindingExtensionsChangedAfterTLS)
	if r.Mode != smtpcheck.TLSStartTLS {
		t.Errorf("Mode = %v", r.Mode)
	}
	if r.Greeting.String() != "220 mx.test ESMTP smtptest" {
		t.Errorf("Greeting = %q", r.Greeting)
	}
	if !r.Extensions.Has("STARTTLS") || r.Extensions.Has("AUTH") {
		t.Errorf("Extensions = %+v", r.Extensions)
	}
	if r.ExtensionsAfterTLS.Has("STARTTLS") || !r.ExtensionsAfterTLS.Has("AUTH") {
		t.Errorf("ExtensionsAfterTLS = %+v", r.ExtensionsAfterTLS)
	}
	if !r.Supports("auth") || !r.Supports("PIPELINING") {
		t.Error("Supports should use the post-TLS extensions")
	}
	if !r.TLS.Authenticated() || r.TLS.Version != tls.VersionTLS13 || r.TLS.ServerName != "mx.test" {
		t.Errorf("TLS = %+v", r.TLS)
	}
	if len(r.TLS.Certificates) != 1 || r.TLS.Certificates[0].DNSNames[0] != "mx.test" {
		t.Errorf("Certificates = %+v", r.TLS.Certificates)
	}
	if got := r.Findings[0].Message; got != "After TLS the server added AUTH PLAIN LOGIN." {
		t.Errorf("finding message = %q", got)
	}
	want := netip.MustParseAddrPort(srv.Addr)
	if r.RemoteAddr != want || r.Stage(smtpcheck.StageConnect).Address != want {
		t.Errorf("RemoteAddr = %v, want %v", r.RemoteAddr, want)
	}
	var sum time.Duration
	for _, s := range r.Stages {
		if s.Duration <= 0 {
			t.Errorf("stage %s has no duration", s.Name)
		}
		sum += s.Duration
	}
	if sum > r.Duration {
		t.Errorf("stage durations %v exceed total %v", sum, r.Duration)
	}
	if r.Stage(smtpcheck.StageHELO) != nil || r.Stage(smtpcheck.StageResolve) != nil {
		t.Error("unattempted stages must be absent")
	}
	if got := r.Stage(smtpcheck.StageEHLO).Command; !strings.HasPrefix(got, "EHLO [127.0.0.1]") {
		t.Errorf("EHLO command = %q, want address literal", got)
	}
	srv.WaitHandled()
}

func TestImplicitTLS(t *testing.T) {
	ca := smtptest.NewCA(t)
	cert := ca.Issue(t, smtptest.Leaf{IPs: []net.IP{net.IPv4(127, 0, 0, 1)}})
	srv := smtptest.NewTLSServer(t, cert, smtptest.Session{}.Handle)

	r := mustProbe(t, &smtpcheck.Prober{TLS: smtpcheck.TLSImplicit, RootCAs: ca.Pool}, srv.Addr)
	if r.Failure != nil {
		t.Fatalf("Failure = %v", r.Failure)
	}
	wantStages(t, r, "connect", "tls", "greeting", "ehlo", "quit")
	wantFindings(t, r)
	if !r.TLS.Authenticated() || r.TLS.ServerName != "" || r.TLS.Identity != "127.0.0.1" {
		t.Errorf("TLS = %+v", r.TLS)
	}
	if r.ExtensionsAfterTLS != nil {
		t.Error("implicit TLS has a single EHLO, reported in Extensions")
	}
}

func TestAutoModeUsesImplicitTLSOn465(t *testing.T) {
	var dialed string
	p := &smtpcheck.Prober{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = addr
		return nil, syscall.ECONNREFUSED
	}}
	r := mustProbe(t, p, "192.0.2.1:465")
	if r.Mode != smtpcheck.TLSImplicit || dialed != "192.0.2.1:465" {
		t.Fatalf("Mode = %v, dialed %q", r.Mode, dialed)
	}
	wantFailure(t, r, "connect", smtpcheck.FailureRefused)
	r = mustProbe(t, p, "192.0.2.1:587")
	if r.Mode != smtpcheck.TLSStartTLS {
		t.Fatalf("Mode = %v on 587", r.Mode)
	}
}

func TestTLSNoneIgnoresSTARTTLS(t *testing.T) {
	cert := smtptest.SelfSigned(t, smtptest.Leaf{DNSNames: []string{"mx.test"}})
	srv := smtptest.NewServer(t, smtptest.Session{Cert: &cert}.Handle)
	r := mustProbe(t, &smtpcheck.Prober{TLS: smtpcheck.TLSNone}, srv.Addr)
	wantStages(t, r, "connect", "greeting", "ehlo", "quit")
	wantFindings(t, r)
	if r.TLS != nil || !r.Extensions.Has("STARTTLS") {
		t.Fatalf("TLS = %+v, Extensions = %+v", r.TLS, r.Extensions)
	}
}

func TestSTARTTLSNotAdvertised(t *testing.T) {
	srv := smtptest.NewServer(t, smtptest.Session{}.Handle)
	r := mustProbe(t, &smtpcheck.Prober{}, srv.Addr)
	if r.Failure != nil {
		t.Fatalf("Failure = %v", r.Failure)
	}
	wantStages(t, r, "connect", "greeting", "ehlo", "quit")
	wantFindings(t, r, smtpcheck.FindingSTARTTLSNotAdvertised)
	if r.TLS != nil || r.TLS.Trusted() {
		t.Error("TLS must be nil and report untrusted")
	}
}

func TestSTARTTLSRejected(t *testing.T) {
	srv := smtptest.NewServer(t, smtptest.Session{
		EHLO: []string{"250-mx.test", "250 STARTTLS"},
	}.Handle)
	r := mustProbe(t, &smtpcheck.Prober{}, srv.Addr)
	if r.Failure != nil {
		t.Fatalf("Failure = %v", r.Failure)
	}
	wantStages(t, r, "connect", "greeting", "ehlo", "starttls", "quit")
	wantFindings(t, r, smtpcheck.FindingSTARTTLSRejected)
	st := r.Stage(smtpcheck.StageSTARTTLS)
	if st.Err == nil || st.Reply.Code != 454 || st.Reply.Enhanced != "4.7.0" {
		t.Fatalf("starttls stage = %+v", st)
	}
}

func TestHELOFallback(t *testing.T) {
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		c.Send("220 old.test SMTP")
		c.Expect("EHLO ")
		c.Send("502 5.5.2 EHLO not supported")
		c.Expect("HELO ")
		c.Send("250 old.test")
		c.Expect("QUIT")
		c.Send("221 bye")
	})
	r := mustProbe(t, &smtpcheck.Prober{}, srv.Addr)
	if r.Failure != nil {
		t.Fatalf("Failure = %v", r.Failure)
	}
	wantStages(t, r, "connect", "greeting", "ehlo", "helo", "quit")
	wantFindings(t, r, smtpcheck.FindingHELOFallbackUsed, smtpcheck.FindingSTARTTLSNotAdvertised)
	if r.Extensions == nil || r.Extensions.Source != "HELO" || len(r.Extensions.List) != 0 {
		t.Fatalf("Extensions = %+v, want empty HELO list", r.Extensions)
	}
	if r.Stage(smtpcheck.StageEHLO).Err == nil {
		t.Error("rejected EHLO must carry an error")
	}
}

func TestRejections(t *testing.T) {
	tests := []struct {
		name     string
		script   func(c *smtptest.Conn)
		stages   []smtpcheck.StageName
		stage    smtpcheck.StageName
		wantQuit bool
	}{
		{
			name: "greeting 554 then QUIT",
			script: func(c *smtptest.Conn) {
				c.Send("554 5.7.1 No SMTP service here")
				c.Expect("QUIT")
				c.Send("221 bye")
			},
			stages: []smtpcheck.StageName{"connect", "greeting", "quit"},
			stage:  "greeting",
		},
		{
			name:   "greeting 421 closes without QUIT",
			script: func(c *smtptest.Conn) { c.Send("421 4.3.2 Busy, try later") },
			stages: []smtpcheck.StageName{"connect", "greeting"},
			stage:  "greeting",
		},
		{
			name: "EHLO 421 no fallback",
			script: func(c *smtptest.Conn) {
				c.Send("220 mx")
				c.Expect("EHLO")
				c.Send("421 4.7.0 Too many connections")
			},
			stages: []smtpcheck.StageName{"connect", "greeting", "ehlo"},
			stage:  "ehlo",
		},
		{
			name: "EHLO 451 then QUIT",
			script: func(c *smtptest.Conn) {
				c.Send("220 mx")
				c.Expect("EHLO")
				c.Send("451 4.3.0 Try again")
				c.Expect("QUIT")
				c.Send("221 bye")
			},
			stages: []smtpcheck.StageName{"connect", "greeting", "ehlo", "quit"},
			stage:  "ehlo",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := smtptest.NewServer(t, tt.script)
			r := mustProbe(t, &smtpcheck.Prober{}, srv.Addr)
			wantStages(t, r, tt.stages...)
			wantFailure(t, r, tt.stage, smtpcheck.FailureRejected)
		})
	}
}

func TestProtocolAndLimitFailures(t *testing.T) {
	tests := []struct {
		name  string
		send  string
		stage smtpcheck.StageName
		kind  smtpcheck.FailureKind
	}{
		{"not smtp", "SSH-2.0-OpenSSH_9.6\r\n", "greeting", smtpcheck.FailureProtocol},
		{"http server", "HTTP/1.1 400 Bad Request\r\n", "greeting", smtpcheck.FailureProtocol},
		{"wrong greeting code", "250 hello\r\n", "greeting", smtpcheck.FailureProtocol},
		{"code changes", "220-a\r\n221 b\r\n", "greeting", smtpcheck.FailureProtocol},
		{"huge line", "220 " + strings.Repeat("x", 10000) + "\r\n", "greeting", smtpcheck.FailureLimit},
		{"endless reply", strings.Repeat("220-x\r\n", 1000), "greeting", smtpcheck.FailureLimit},
		{"closed mid line", "220 hel", "greeting", smtpcheck.FailureClosed},
		{"closed silently", "", "greeting", smtpcheck.FailureClosed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := smtptest.NewServer(t, func(c *smtptest.Conn) { c.Raw(tt.send) })
			r := mustProbe(t, &smtpcheck.Prober{}, srv.Addr)
			wantFailure(t, r, tt.stage, tt.kind)
			if r.Stage(tt.stage).Err == nil {
				t.Error("failed stage must carry the error")
			}
		})
	}
}

func TestPartialReplyIsEvidence(t *testing.T) {
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		c.Send("220 mx")
		c.Expect("EHLO")
		c.Raw("250-mx\r\n250-SIZE 10\r\n")
	})
	r := mustProbe(t, &smtpcheck.Prober{}, srv.Addr)
	wantFailure(t, r, "ehlo", smtpcheck.FailureClosed)
	if got := r.Stage(smtpcheck.StageEHLO).Reply.Lines; !reflect.DeepEqual(got, []string{"mx", "SIZE 10"}) {
		t.Fatalf("partial reply = %q", got)
	}
	if r.Extensions != nil {
		t.Error("extensions from an incomplete EHLO must be unknown (nil)")
	}
}

func TestLineFindings(t *testing.T) {
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		c.Raw("220 " + strings.Repeat("x", 600) + "\r\n")
		c.Expect("EHLO")
		c.Raw("250-mx\n250 SIZE 10\n")
		c.Expect("QUIT")
		c.Send("221 bye")
	})
	r := mustProbe(t, &smtpcheck.Prober{TLS: smtpcheck.TLSNone}, srv.Addr)
	if r.Failure != nil {
		t.Fatalf("Failure = %v", r.Failure)
	}
	wantFindings(t, r, smtpcheck.FindingReplyLineTooLong, smtpcheck.FindingBareLFLineEnding)
	if r.Findings[0].Stage != "greeting" || r.Findings[1].Stage != "ehlo" {
		t.Errorf("findings = %+v", r.Findings)
	}
}

func TestDataAfterSTARTTLSReply(t *testing.T) {
	ca := smtptest.NewCA(t)
	cert := ca.Issue(t, smtptest.Leaf{DNSNames: []string{"mx.test"}})
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		c.Send("220 mx")
		c.Expect("EHLO")
		c.Send("250-mx", "250 STARTTLS")
		c.Expect("STARTTLS")
		c.Raw("220 go ahead\r\n250-INJECTED\r\n250 AUTH PLAIN\r\n")
		if !c.StartTLS(cert) {
			return
		}
		c.Expect("EHLO")
		c.Send("250-mx", "250 SIZE 100")
		c.Expect("QUIT")
		c.Send("221 bye")
	})
	r := mustProbe(t, &smtpcheck.Prober{RootCAs: ca.Pool, ServerName: "mx.test"}, srv.Addr)
	if r.Failure != nil {
		t.Fatalf("Failure = %v", r.Failure)
	}
	if got := findingCodes(r); len(got) == 0 || got[0] != smtpcheck.FindingDataAfterSTARTTLSReply {
		t.Fatalf("findings = %v", got)
	}
	if r.ExtensionsAfterTLS.Has("AUTH") || r.ExtensionsAfterTLS.Has("INJECTED") {
		t.Fatal("injected plaintext must not reach the post-TLS extensions")
	}
}
