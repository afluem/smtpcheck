package smtpcheck_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/ehloguild/smtpcheck"
)

func ExampleProbe() {
	report, err := smtpcheck.Probe(context.Background(), "smtp.example.com:587")
	if err != nil {
		log.Fatal(err)
	}
	if report.Failure != nil {
		fmt.Printf("stopped at %s (%s): %v\n", report.Failure.Stage, report.Failure.Kind, report.Failure.Err)
		return
	}
	fmt.Println("TLS authenticated:", report.TLS.Authenticated())
	fmt.Println("SMTPUTF8:", report.Supports("SMTPUTF8"))
}

func ExampleProber() {
	p := smtpcheck.Prober{
		Timeout:   10 * time.Second,
		TLS:       smtpcheck.TLSStartTLS,
		HelloName: "probe.example.net",
	}
	report, err := p.Probe(context.Background(), "mx.example.com:25")
	if err != nil {
		log.Fatal(err)
	}
	switch {
	case report.TLS == nil:
		fmt.Println("no TLS session; see findings:", report.Findings)
	case !report.TLS.Authenticated():
		fmt.Println("encrypted, but not authenticated:", report.TLS.TrustErr, report.TLS.HostnameErr)
	default:
		fmt.Println("encrypted and authenticated with", tls.VersionName(report.TLS.Version))
	}
}

func ExampleProber_implicitTLS() {
	p := smtpcheck.Prober{TLS: smtpcheck.TLSImplicit}
	report, err := p.Probe(context.Background(), "smtp.example.com:465")
	if err != nil {
		log.Fatal(err)
	}
	if report.TLS != nil {
		fmt.Println(tls.VersionName(report.TLS.Version), tls.CipherSuiteName(report.TLS.CipherSuite))
	}
}

func ExampleTLS_certificate() {
	report, err := smtpcheck.Probe(context.Background(), "smtp.example.com:587")
	if err != nil || report.TLS == nil || len(report.TLS.Certificates) == 0 {
		return
	}
	leaf := report.TLS.Certificates[0]
	fmt.Println("subject:", leaf.Subject)
	fmt.Println("expires in:", time.Until(leaf.NotAfter).Round(24*time.Hour))

	var unknown x509.UnknownAuthorityError
	if errors.As(report.TLS.TrustErr, &unknown) {
		fmt.Println("issuer is not in the trusted roots")
	}
	for _, f := range report.Findings {
		if f.Code == smtpcheck.FindingCertificateExpired {
			fmt.Println(f.Message)
		}
	}
}

func ExampleExtensions() {
	report, err := smtpcheck.Probe(context.Background(), "smtp.example.com:587")
	if err != nil {
		log.Fatal(err)
	}
	ext := report.ExtensionsAfterTLS
	if ext == nil {
		ext = report.Extensions
	}
	if ext == nil {
		fmt.Println("extensions unknown: EHLO did not complete")
		return
	}
	if size, ok := ext.Size(); ok {
		fmt.Println("max message size:", size)
	}
	fmt.Println("AUTH:", ext.AuthMechanisms())
	for _, x := range ext.List {
		fmt.Println(x.Keyword, x.Params)
	}
}

func ExampleReport_partial() {
	report, err := smtpcheck.Probe(context.Background(), "mx.example.com:25")
	if err != nil {
		log.Fatal(err)
	}
	for _, s := range report.Stages {
		status := "ok"
		if s.Err != nil {
			status = s.Err.Error()
		}
		fmt.Printf("%-9s %8v  %s\n", s.Name, s.Duration.Round(time.Millisecond), status)
	}
	if f := report.Failure; f != nil && f.Kind == smtpcheck.FailureTimeout && f.Stage == smtpcheck.StageConnect {
		fmt.Println("no TCP answer; outbound port 25 may be blocked on this network")
	}
}

func ExampleReport_monitoring() {
	report, err := smtpcheck.Probe(context.Background(), "smtp.example.com:587")
	if err != nil {
		log.Fatal(err)
	}
	up := 0
	if report.Failure == nil {
		up = 1
	}
	fmt.Fprintf(os.Stdout, "smtp_up %d\n", up)
	if tlsStage := report.Stage(smtpcheck.StageTLS); tlsStage != nil && tlsStage.Err == nil {
		fmt.Fprintf(os.Stdout, "smtp_tls_handshake_seconds %f\n", tlsStage.Duration.Seconds())
	}
	if report.TLS != nil && len(report.TLS.Certificates) > 0 {
		fmt.Fprintf(os.Stdout, "smtp_cert_expiry_timestamp %d\n", report.TLS.Certificates[0].NotAfter.Unix())
	}
}

func ExampleProber_publicAddressesOnly() {
	dialer := &net.Dialer{
		ControlContext: func(ctx context.Context, network, address string, c syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			a := ap.Addr().Unmap()
			if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
				return fmt.Errorf("refusing to connect to non-public address %s", a)
			}
			return nil
		},
	}
	p := smtpcheck.Prober{DialContext: dialer.DialContext}
	report, err := p.Probe(context.Background(), "user-supplied.example:25")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(report.Failure)
}

func ExampleReport_Err() {
	check := func(ctx context.Context, target string) error {
		report, err := smtpcheck.Probe(ctx, target)
		if err != nil {
			return err
		}
		if err := report.Err(); err != nil {
			return fmt.Errorf("%s: %w (%s)", target, err, report.Failure.Hint)
		}
		return nil
	}
	if err := check(context.Background(), "smtp.example.com:587"); err != nil {
		log.Println(err)
	}
}
