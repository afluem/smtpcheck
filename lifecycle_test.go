package smtpcheck_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ehloguild/smtpcheck"
	"github.com/ehloguild/smtpcheck/internal/smtptest"
)

func TestTimeoutIsEvidenceNotError(t *testing.T) {
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		_, _ = c.ReadLine()
	})
	start := time.Now()
	r, err := (&smtpcheck.Prober{Timeout: 200 * time.Millisecond}).Probe(context.Background(), srv.Addr)
	if err != nil {
		t.Fatalf("err = %v; our own timeout is an observation", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("probe took %v with a 200ms timeout", elapsed)
	}
	wantFailure(t, r, "greeting", smtpcheck.FailureTimeout)
	if got := r.Failure.Err.Error(); got != "no response within the 200ms probe timeout" {
		t.Errorf("error = %q", got)
	}
	srv.WaitHandled()
}

func TestCallerCancellation(t *testing.T) {
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		_, _ = c.ReadLine()
	})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	r, err := smtpcheck.Probe(ctx, srv.Addr)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("cancellation did not interrupt the read")
	}
	if r == nil {
		t.Fatal("report must hold partial evidence")
	}
	wantFailure(t, r, "greeting", smtpcheck.FailureCanceled)
	wantStages(t, r, "connect", "greeting")
	srv.WaitHandled()
}

func TestCallerDeadline(t *testing.T) {
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		_, _ = c.ReadLine()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	r, err := smtpcheck.Probe(ctx, srv.Addr)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	wantFailure(t, r, "greeting", smtpcheck.FailureCanceled)
}

func TestCancelDuringTLSHandshake(t *testing.T) {
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		c.Send("220 mx")
		c.Expect("EHLO")
		c.Send("250-mx", "250 STARTTLS")
		c.Expect("STARTTLS")
		c.Send("220 go")
		for {
			if _, err := c.ReadLine(); err != nil {
				return
			}
		}
	})
	r, err := (&smtpcheck.Prober{Timeout: 200 * time.Millisecond}).Probe(context.Background(), srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	wantFailure(t, r, "tls", smtpcheck.FailureTimeout)
	srv.WaitHandled()
}

func TestConnectionClosedOnEveryPath(t *testing.T) {
	untilClosed := func(c *smtptest.Conn) {
		smtptest.Session{}.Handle(c)
		_, _ = c.ReadLine()
	}
	for _, mode := range []smtpcheck.TLSMode{smtpcheck.TLSStartTLS, smtpcheck.TLSNone} {
		srv := smtptest.NewServer(t, untilClosed)
		mustProbe(t, &smtpcheck.Prober{TLS: mode}, srv.Addr)
		srv.WaitHandled()
	}
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) {
		c.Send("220 mx")
		c.Expect("EHLO")
		c.Raw("garbage\r\n")
		_, _ = c.ReadLine()
	})
	r := mustProbe(t, &smtpcheck.Prober{}, srv.Addr)
	wantFailure(t, r, "ehlo", smtpcheck.FailureProtocol)
	srv.WaitHandled()
}

func TestConnectionRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	r := mustProbe(t, &smtpcheck.Prober{}, addr)
	wantFailure(t, r, "connect", smtpcheck.FailureRefused)
	if r.RemoteAddr.IsValid() || r.Greeting != nil {
		t.Fatal("no connection means no remote address and no greeting")
	}
	if !errors.Is(r.Failure, syscall.ECONNREFUSED) {
		t.Errorf("Failure does not unwrap to ECONNREFUSED: %v", r.Failure)
	}
}

var twoAddresses = smtptest.Resolver(map[string][]netip.Addr{
	"mx.test.": {netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")},
})

func TestTriesEachAddressInOrder(t *testing.T) {
	srv := smtptest.NewServer(t, smtptest.Session{}.Handle)
	_, port, _ := net.SplitHostPort(srv.Addr)
	var dialed []string
	p := &smtpcheck.Prober{Resolver: twoAddresses, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		if !strings.HasPrefix(addr, "127.0.0.1:") {
			return nil, syscall.ECONNREFUSED
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}
	r := mustProbe(t, p, "mx.test:"+port)
	if r.Failure != nil {
		t.Fatalf("Failure = %v", r.Failure)
	}
	if r.Stages[0].Name != smtpcheck.StageResolve || len(r.Addresses) != 2 || len(dialed) != 2 {
		t.Fatalf("stages = %v, addresses = %v", stageNames(r), r.Addresses)
	}
	connects := 0
	for _, s := range r.Stages {
		if s.Name == smtpcheck.StageConnect {
			connects++
		}
	}
	if connects != len(dialed) || r.RemoteAddr.String() != dialed[len(dialed)-1] {
		t.Fatalf("connect stages %d, dialed %v, remote %v", connects, dialed, r.RemoteAddr)
	}
}

func TestDNSFailure(t *testing.T) {
	r := mustProbe(t, &smtpcheck.Prober{Resolver: smtptest.Resolver(nil)}, "missing.test:25")
	wantStages(t, r, "resolve")
	wantFailure(t, r, "resolve", smtpcheck.FailureDNS)
	var dnsErr *net.DNSError
	if !errors.As(r.Failure.Err, &dnsErr) || !dnsErr.IsNotFound {
		t.Fatalf("Failure.Err = %T %v", r.Failure.Err, r.Failure.Err)
	}
	if !strings.Contains(r.Failure.Hint, "MX record") {
		t.Errorf("Hint = %q", r.Failure.Hint)
	}
}

func TestDroppedAddressDoesNotStarveNext(t *testing.T) {
	srv := smtptest.NewServer(t, smtptest.Session{}.Handle)
	_, port, _ := net.SplitHostPort(srv.Addr)
	var first string
	p := &smtpcheck.Prober{Timeout: 4 * time.Second, Resolver: twoAddresses, TLS: smtpcheck.TLSNone,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if first == "" || first == addr {
				first = addr
				<-ctx.Done()
				return nil, ctx.Err()
			}
			var d net.Dialer
			return d.DialContext(ctx, network, strings.Replace(addr, "[::1]", "127.0.0.1", 1))
		}}
	start := time.Now()
	r := mustProbe(t, p, "mx.test:"+port)
	if r.Failure != nil {
		t.Fatalf("Failure = %v; the second address was starved", r.Failure)
	}
	if got := r.Stages[1]; got.Name != smtpcheck.StageConnect || got.Err == nil || got.Duration > 3*time.Second {
		t.Fatalf("first attempt = %+v; want a failed attempt bounded to half the timeout", got)
	}
	if time.Since(start) > 3500*time.Millisecond {
		t.Fatalf("probe took %v", time.Since(start))
	}
}

func TestReportErrIsUntypedNil(t *testing.T) {
	var r smtpcheck.Report
	if err := r.Err(); err != nil {
		t.Fatalf("Err() = %#v, want a nil error interface", err)
	}
	if got := (&smtpcheck.Failure{Stage: "connect", Kind: "timeout"}).Error(); got != "connect: timeout: unknown error" {
		t.Errorf("Error() with nil Err = %q", got)
	}
}

func TestInvalidInput(t *testing.T) {
	tests := []struct {
		target string
		p      smtpcheck.Prober
		want   error
		msg    string
	}{
		{target: "", want: smtpcheck.ErrInvalidTarget, msg: "target is empty"},
		{target: "smtp.example.com", want: smtpcheck.ErrInvalidTarget, msg: "smtp.example.com:587 for submission"},
		{target: "2001:db8::1", want: smtpcheck.ErrInvalidTarget, msg: "[2001:db8::1]:25"},
		{target: "smtp://smtp.example.com:25", want: smtpcheck.ErrInvalidTarget, msg: "looks like a URL"},
		{target: "smtp.example.com:0", want: smtpcheck.ErrInvalidTarget, msg: "from 1 to 65535"},
		{target: "smtp.example.com:smtp", want: smtpcheck.ErrInvalidTarget, msg: "from 1 to 65535"},
		{target: "bad host:25", want: smtpcheck.ErrInvalidTarget, msg: "not a valid host name"},
		{target: "evil\r\nRCPT:25", want: smtpcheck.ErrInvalidTarget},
		{target: "192.0.2.1:25", p: smtpcheck.Prober{Timeout: -1}, want: smtpcheck.ErrInvalidConfig},
		{target: "192.0.2.1:25", p: smtpcheck.Prober{TLS: 9}, want: smtpcheck.ErrInvalidConfig},
		{target: "192.0.2.1:25", p: smtpcheck.Prober{Network: "udp"}, want: smtpcheck.ErrInvalidConfig},
		{target: "192.0.2.1:25", p: smtpcheck.Prober{Network: "tcp6"}, want: smtpcheck.ErrInvalidTarget},
		{target: "[2001:db8::1]:25", p: smtpcheck.Prober{Network: "tcp4"}, want: smtpcheck.ErrInvalidTarget},
		{target: "192.0.2.1:25", p: smtpcheck.Prober{HelloName: "x\r\nMAIL FROM:<>"}, want: smtpcheck.ErrInvalidConfig},
		{target: "192.0.2.1:25", p: smtpcheck.Prober{HelloName: "[not-an-ip]"}, want: smtpcheck.ErrInvalidConfig},
		{target: "192.0.2.1:25", p: smtpcheck.Prober{HelloName: "probe_1.example.com"}, want: smtpcheck.ErrInvalidConfig},
		{target: "[fe80::1%x\r\nMAIL FROM:<a@example.com>]:25", want: smtpcheck.ErrInvalidTarget, msg: "IPv6 zone"},
		{target: "[fe80::1%a b]:25", want: smtpcheck.ErrInvalidTarget, msg: "IPv6 zone"},
		{target: "192.0.2.1:25", p: smtpcheck.Prober{ServerName: "a b"}, want: smtpcheck.ErrInvalidConfig},
	}
	for _, tt := range tests {
		r, err := tt.p.Probe(context.Background(), tt.target)
		if !errors.Is(err, tt.want) || r != nil {
			t.Errorf("Probe(%q) = %v, %v; want nil, %v", tt.target, r, err, tt.want)
			continue
		}
		if tt.msg != "" && !strings.Contains(err.Error(), tt.msg) {
			t.Errorf("Probe(%q) error %q does not contain %q", tt.target, err, tt.msg)
		}
	}
}

func TestValidHelloNames(t *testing.T) {
	for _, h := range []string{"probe.example.com", "[192.0.2.1]", "[IPv6:2001:db8::1]", "localhost"} {
		srv := smtptest.NewServer(t, smtptest.Session{}.Handle)
		r := mustProbe(t, &smtpcheck.Prober{HelloName: h}, srv.Addr)
		if got := r.Stage(smtpcheck.StageEHLO).Command; got != "EHLO "+h {
			t.Errorf("command = %q", got)
		}
	}
}

func TestTLSModeText(t *testing.T) {
	for _, m := range []smtpcheck.TLSMode{smtpcheck.TLSAuto, smtpcheck.TLSStartTLS, smtpcheck.TLSImplicit, smtpcheck.TLSNone} {
		b, err := m.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var got smtpcheck.TLSMode
		if err := got.UnmarshalText([]byte(strings.ToUpper(string(b)))); err != nil || got != m {
			t.Errorf("round trip of %v = %v, %v", m, got, err)
		}
	}
	var m smtpcheck.TLSMode
	if err := m.UnmarshalText([]byte("required")); err == nil {
		t.Error("unknown mode accepted")
	}
}

func TestJSONShape(t *testing.T) {
	srv := smtptest.NewServer(t, smtptest.Session{}.Handle)
	r := mustProbe(t, &smtpcheck.Prober{}, srv.Addr)
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	want := []string{"addresses", "duration_ms", "extensions", "extensions_after_tls", "failure", "findings",
		"greeting", "mode", "remote_address", "schema_version", "smtpcheck_version", "stages", "start", "target", "tls"}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("keys = %v", keys)
	}
	if m["tls"] != nil || m["failure"] != nil || m["extensions_after_tls"] != nil {
		t.Error("unreached parts must be null")
	}
	if m["schema_version"] != float64(smtpcheck.ReportSchemaVersion) || m["smtpcheck_version"] == "" {
		t.Errorf("schema_version = %v, smtpcheck_version = %v", m["schema_version"], m["smtpcheck_version"])
	}
	finding := m["findings"].([]any)[0].(map[string]any)
	if finding["doc_url"] != smtpcheck.FindingSTARTTLSNotAdvertised.DocURL() {
		t.Errorf("finding doc_url = %v", finding["doc_url"])
	}
	if m["mode"] != "starttls" {
		t.Errorf("mode = %v", m["mode"])
	}
	stage := m["stages"].([]any)[1].(map[string]any)
	if stage["name"] != "greeting" || stage["reply"].(map[string]any)["code"] != 220.0 {
		t.Errorf("greeting stage = %v", stage)
	}
	if _, ok := stage["duration_ms"].(float64); !ok {
		t.Errorf("duration_ms = %v", stage["duration_ms"])
	}
}

func TestJSONFailureAndTLS(t *testing.T) {
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) { c.Send("554 5.7.1 go away") })
	r := mustProbe(t, &smtpcheck.Prober{}, srv.Addr)
	b, _ := json.Marshal(r.Failure)
	if !strings.Contains(string(b), `"stage":"greeting","kind":"rejected","error":"server replied \"554 5.7.1 go away\""`) {
		t.Errorf("failure JSON = %s", b)
	}
	tlsJSON, _ := json.Marshal(smtpcheck.TLS{Version: 0x0304, CipherSuite: 0x1301, TrustErr: errors.New("bad")})
	for _, want := range []string{`"version":"TLS 1.3"`, `"cipher_suite":"TLS_AES_128_GCM_SHA256"`, `"trusted":false`,
		`"trust_error":"bad"`, `"hostname_matches":true`, `"hostname_error":null`, `"authenticated":false`, `"certificates":[]`} {
		if !strings.Contains(string(tlsJSON), want) {
			t.Errorf("TLS JSON %s lacks %s", tlsJSON, want)
		}
	}
}

func TestConcurrentProbesShareProber(t *testing.T) {
	srv := smtptest.NewServer(t, smtptest.Session{}.Handle)
	p := &smtpcheck.Prober{TLS: smtpcheck.TLSNone}
	errs := make(chan error, 8)
	for range 8 {
		go func() {
			r, err := p.Probe(context.Background(), srv.Addr)
			if err == nil && r.Failure != nil {
				err = r.Failure
			}
			errs <- err
		}()
	}
	for range 8 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

func TestDialerPolicySeesResolvedAddress(t *testing.T) {
	srv := smtptest.NewServer(t, smtptest.Session{}.Handle)
	_, port, _ := net.SplitHostPort(srv.Addr)
	var seen []string
	blocked := errors.New("non-public address")
	dialer := &net.Dialer{ControlContext: func(ctx context.Context, network, address string, c syscall.RawConn) error {
		seen = append(seen, address)
		return blocked
	}}
	resolver := smtptest.Resolver(map[string][]netip.Addr{"mx.test.": {netip.MustParseAddr("127.0.0.1")}})
	r := mustProbe(t, &smtpcheck.Prober{DialContext: dialer.DialContext, Resolver: resolver}, "mx.test:"+port)
	wantFailure(t, r, "connect", smtpcheck.FailureNetwork)
	if !errors.Is(r.Failure, blocked) || r.Greeting != nil || len(seen) == 0 {
		t.Fatalf("Failure = %v, seen = %v", r.Failure, seen)
	}
	for _, a := range seen {
		if a != "127.0.0.1:"+port {
			t.Errorf("dialer saw %q, want a resolved ip:port", a)
		}
	}
}

func TestNoEHLOIdentityFromANonIPLocalAddress(t *testing.T) {
	client, server := net.Pipe()
	got := make(chan string, 1)
	go func() {
		defer server.Close()
		_, _ = server.Write([]byte("220 mx\r\n"))
		buf := make([]byte, 512)
		n, _ := server.Read(buf)
		got <- string(buf[:n])
		_, _ = server.Write([]byte("221 bye\r\n"))
	}()
	p := &smtpcheck.Prober{TLS: smtpcheck.TLSNone, DialContext: func(context.Context, string, string) (net.Conn, error) { return client, nil }}
	r := mustProbe(t, p, "192.0.2.1:25")
	wantFailure(t, r, "ehlo", smtpcheck.FailureLocal)
	if line := <-got; strings.HasPrefix(line, "EHLO") {
		t.Errorf("sent %q with an invented identity; want QUIT and a failure asking for HelloName", line)
	}
	if !strings.Contains(r.Failure.Error(), "HelloName") {
		t.Errorf("Failure = %v, want it to name HelloName", r.Failure)
	}
}

func TestTimeoutKeepsTheUnderlyingError(t *testing.T) {
	srv := smtptest.NewServer(t, func(c *smtptest.Conn) { _, _ = c.ReadLine() })
	r := mustProbe(t, &smtpcheck.Prober{Timeout: 200 * time.Millisecond}, srv.Addr)
	wantFailure(t, r, "greeting", smtpcheck.FailureTimeout)
	var op *net.OpError
	if !errors.As(r.Failure.Err, &op) {
		t.Errorf("Failure.Err = %v; errors.As with *net.OpError fails for a timeout", r.Failure.Err)
	}
}
