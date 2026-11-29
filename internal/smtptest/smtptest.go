// Package smtptest provides a scripted SMTP server and TLS fixtures for tests.
package smtptest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// Server accepts connections on a loopback port and runs a handler for each.
type Server struct {
	// Addr is the "127.0.0.1:port" address to probe.
	Addr string

	t       testing.TB
	ln      net.Listener
	wg      sync.WaitGroup
	mu      sync.Mutex
	conns   map[net.Conn]bool
	closed  chan struct{}
	handled chan struct{}
}

// NewServer starts a plaintext server. It is closed when the test ends, after
// every handler has returned.
func NewServer(t testing.TB, handler func(*Conn)) *Server {
	return start(t, nil, handler)
}

// NewTLSServer starts a server that negotiates TLS on accept, as with implicit
// TLS on port 465.
func NewTLSServer(t testing.TB, cert tls.Certificate, handler func(*Conn)) *Server {
	return start(t, &cert, handler)
}

func start(t testing.TB, cert *tls.Certificate, handler func(*Conn)) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("smtptest: listen: %v", err)
	}
	s := &Server{
		Addr:    ln.Addr().String(),
		t:       t,
		ln:      ln,
		conns:   map[net.Conn]bool{},
		closed:  make(chan struct{}),
		handled: make(chan struct{}, 64),
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns[nc] = true
			s.mu.Unlock()
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer func() {
					s.mu.Lock()
					delete(s.conns, nc)
					s.mu.Unlock()
					nc.Close()
					s.handled <- struct{}{}
				}()
				var c net.Conn = nc
				if cert != nil {
					tc := tls.Server(nc, &tls.Config{Certificates: []tls.Certificate{*cert}})
					if err := tc.Handshake(); err != nil {
						return
					}
					c = tc
				}
				handler(&Conn{t: t, raw: nc, c: c, r: bufio.NewReader(c), TLS: cert != nil})
			}()
		}
	}()
	t.Cleanup(s.Close)
	return s
}

// Close stops the listener, closes open connections and waits for handlers.
func (s *Server) Close() {
	select {
	case <-s.closed:
		return
	default:
		close(s.closed)
	}
	s.ln.Close()
	s.mu.Lock()
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// WaitHandled blocks until one handler has returned, or fails the test after
// five seconds. It shows that the server saw the client close the connection.
func (s *Server) WaitHandled() {
	s.t.Helper()
	select {
	case <-s.handled:
	case <-time.After(5 * time.Second):
		s.t.Fatal("smtptest: handler did not return within 5s")
	}
}

// Conn is the server side of one connection.
type Conn struct {
	// TLS is true once the connection is encrypted.
	TLS bool

	t   testing.TB
	raw net.Conn
	c   net.Conn
	r   *bufio.Reader
}

// Send writes each line followed by CRLF.
func (c *Conn) Send(lines ...string) {
	for _, l := range lines {
		c.Raw(l + "\r\n")
	}
}

// Raw writes s unchanged.
func (c *Conn) Raw(s string) {
	_, _ = io.WriteString(c.c, s)
}

// Read reads raw bytes from the connection.
func (c *Conn) Read(p []byte) (int, error) { return c.r.Read(p) }

// ReadLine reads one line without its line ending.
func (c *Conn) ReadLine() (string, error) {
	l, err := c.r.ReadString('\n')
	return strings.TrimRight(l, "\r\n"), err
}

// Expect reads one line and reports a test error unless it starts with
// prefix, compared case-insensitively. It returns the line.
func (c *Conn) Expect(prefix string) string {
	l, err := c.ReadLine()
	if err != nil {
		c.t.Errorf("smtptest: expected %q, read error: %v", prefix, err)
		return ""
	}
	if !strings.HasPrefix(strings.ToUpper(l), strings.ToUpper(prefix)) {
		c.t.Errorf("smtptest: expected %q, got %q", prefix, l)
	}
	return l
}

// StartTLS performs the server side of a TLS handshake on the connection.
func (c *Conn) StartTLS(cert tls.Certificate) bool {
	tc := tls.Server(c.raw, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10})
	if err := tc.Handshake(); err != nil {
		return false
	}
	c.c, c.r, c.TLS = tc, bufio.NewReader(tc), true
	return true
}

// StartTLSWithConfig is StartTLS with a caller-supplied configuration.
func (c *Conn) StartTLSWithConfig(cfg *tls.Config) bool {
	tc := tls.Server(c.raw, cfg)
	if err := tc.Handshake(); err != nil {
		return false
	}
	c.c, c.r, c.TLS = tc, bufio.NewReader(tc), true
	return true
}

// Session describes a well-behaved ESMTP server. Zero fields take the
// defaults shown on each field.
type Session struct {
	// Greeting defaults to "220 mx.test ESMTP smtptest".
	Greeting []string

	// EHLO defaults to a reply advertising PIPELINING, SIZE 10240000 and,
	// when Cert is set, STARTTLS.
	EHLO []string

	// EHLOTLS is the EHLO reply after STARTTLS. It defaults to EHLO without
	// STARTTLS, plus AUTH PLAIN LOGIN.
	EHLOTLS []string

	// Cert enables STARTTLS. Without it STARTTLS is answered with 454.
	Cert *tls.Certificate
}

// Handle serves one connection according to the session description.
func (s Session) Handle(c *Conn) {
	greeting := s.Greeting
	if greeting == nil {
		greeting = []string{"220 mx.test ESMTP smtptest"}
	}
	ehlo := s.EHLO
	if ehlo == nil {
		ehlo = []string{"250-mx.test", "250-PIPELINING", "250-SIZE 10240000"}
		if s.Cert != nil {
			ehlo = append(ehlo, "250 STARTTLS")
		} else {
			ehlo[len(ehlo)-1] = "250 SIZE 10240000"
		}
	}
	ehloTLS := s.EHLOTLS
	if ehloTLS == nil {
		ehloTLS = []string{"250-mx.test", "250-PIPELINING", "250-SIZE 10240000", "250 AUTH PLAIN LOGIN"}
	}
	c.Send(greeting...)
	for {
		l, err := c.ReadLine()
		if err != nil {
			return
		}
		verb, _, _ := strings.Cut(strings.ToUpper(l), " ")
		switch verb {
		case "EHLO":
			if c.TLS {
				c.Send(ehloTLS...)
			} else {
				c.Send(ehlo...)
			}
		case "HELO":
			c.Send("250 mx.test")
		case "STARTTLS":
			if s.Cert == nil || c.TLS {
				c.Send("454 4.7.0 TLS not available")
				continue
			}
			c.Send("220 2.0.0 Ready to start TLS")
			if !c.StartTLS(*s.Cert) {
				return
			}
		case "QUIT":
			c.Send("221 2.0.0 Bye")
			return
		default:
			c.Send("502 5.5.2 Command not recognized")
		}
	}
}

// CA is a throwaway certificate authority.
type CA struct {
	Cert  *x509.Certificate
	Pool  *x509.CertPool
	key   *ecdsa.PrivateKey
	chain [][]byte
}

// NewCA creates a CA valid from one day ago for ten years.
func NewCA(t testing.TB) *CA {
	t.Helper()
	key := newKey(t)
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "smtptest CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("smtptest: create CA: %v", err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &CA{Cert: cert, Pool: pool, key: key}
}

// Intermediate creates a CA signed by ca. Certificates it issues carry it as
// the second certificate of their chain, and its Pool holds only the root.
func (ca *CA) Intermediate(t testing.TB) *CA {
	t.Helper()
	key := newKey(t)
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "smtptest intermediate"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(5 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("smtptest: create intermediate: %v", err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &CA{Cert: cert, Pool: ca.Pool, key: key, chain: append([][]byte{der}, ca.chain...)}
}

// Leaf describes a server certificate to issue. Zero times mean valid from one
// hour ago for 30 days.
type Leaf struct {
	DNSNames  []string
	IPs       []net.IP
	NotBefore time.Time
	NotAfter  time.Time
}

// Issue creates a server certificate signed by the CA.
func (ca *CA) Issue(t testing.TB, l Leaf) tls.Certificate {
	t.Helper()
	c := issue(t, l, ca.Cert, ca.key)
	c.Certificate = append(c.Certificate, ca.chain...)
	return c
}

// SelfSigned creates a self-signed server certificate.
func SelfSigned(t testing.TB, l Leaf) tls.Certificate {
	t.Helper()
	return issue(t, l, nil, nil)
}

func issue(t testing.TB, l Leaf, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) tls.Certificate {
	key := newKey(t)
	if l.NotBefore.IsZero() {
		l.NotBefore = time.Now().Add(-time.Hour)
	}
	if l.NotAfter.IsZero() {
		l.NotAfter = time.Now().Add(30 * 24 * time.Hour)
	}
	cn := "smtptest"
	if len(l.DNSNames) > 0 {
		cn = l.DNSNames[0]
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     l.DNSNames,
		IPAddresses:  l.IPs,
		NotBefore:    l.NotBefore,
		NotAfter:     l.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if parent == nil {
		parent, parentKey = tpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("smtptest: create certificate: %v", err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("smtptest: generate key: %v", err)
	}
	return key
}
