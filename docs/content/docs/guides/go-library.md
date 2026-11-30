---
title: Embed the Go library
weight: 4
description: Configure a Prober, read the Report, handle partial results and errors.
---

```bash
go get github.com/ehloguild/smtpcheck
```

The full API, with runnable examples, is on
[pkg.go.dev](https://pkg.go.dev/github.com/ehloguild/smtpcheck).

## The common path

```go
report, err := smtpcheck.Probe(ctx, "smtp.example.com:587")
```

`Probe` uses the zero-value `Prober`: 30 second timeout, automatic TLS mode,
system roots.

## Configure with a Prober

`Prober` is a plain struct, in the style of `net.Dialer` and `http.Client`.
Its zero value is the default, it is not modified by `Probe`, and one value is
safe to share across goroutines.

```go
p := smtpcheck.Prober{
	Timeout:    10 * time.Second,
	TLS:        smtpcheck.TLSStartTLS,
	HelloName:  "probe.example.net",
	ServerName: "mx1.example.com",
	RootCAs:    pool,
	Network:    "tcp4",
}
report, err := p.Probe(ctx, "203.0.113.25:25")
```

| Field | Zero value | Use it to |
|---|---|---|
| `Timeout` | 30s | Bound the whole probe, DNS to QUIT |
| `TLS` | `TLSAuto` | Force `TLSStartTLS`, `TLSImplicit` or `TLSNone` |
| `HelloName` | local address literal | Send a domain with EHLO and HELO (letters, digits and hyphens); required when `DialContext` returns a connection without an IP local address |
| `ServerName` | target host | Set SNI and the certificate identity when probing by IP |
| `RootCAs` | system roots | Verify against a private CA, in pure Go |
| `Network` | `tcp` | Restrict to `tcp4` or `tcp6` |
| `DialContext` | `net.Dialer` | Enforce an address policy, use a proxy, test |
| `Resolver` | `net.DefaultResolver` | Query specific DNS servers |

Go 1.25 and later refuse TLS 1.2 servers that sign only with SHA-1 (RFC
9155), so the handshake with such a server fails instead of being
described. The `smtpcheck` command accepts them. A program that imports the
library and needs to describe those servers adds this to its `go.mod`:

```text {filename="go.mod"}
godebug tlssha1=1
```
| `Progress` | nil | Show which stage is running while the probe waits |

`Progress` is called as each stage starts, with what it acts on: the host
while resolving, the `ip:port` being dialed, the TLS server name, or the SMTP
command. It runs on the goroutine that called `Probe`, so keep it short:

```go
p := smtpcheck.Prober{
	Progress: func(stage smtpcheck.StageName, subject string) {
		log.Printf("%s %s", stage, subject)
	},
}
```

## Errors and failures

```go
report, err := p.Probe(ctx, target)
switch {
case errors.Is(err, smtpcheck.ErrInvalidTarget), errors.Is(err, smtpcheck.ErrInvalidConfig):
	return err // report is nil; the message says how to fix the input
case err != nil:
	return err // ctx ended; report holds partial evidence
}
if f := report.Failure; f != nil {
	log.Printf("stopped at %s (%s): %v; next: %s", f.Stage, f.Kind, f.Err, f.Hint)
}
```

`Failure.Err` keeps the cause, so `errors.Is(report.Err(), syscall.ECONNREFUSED)`
and `errors.As` with `*net.OpError` or `x509.HostnameError` work.

> [!WARNING]
> Return `report.Err()`, not `report.Failure`, as an `error`. A nil `*Failure`
> stored in an `error` interface is not a nil error.

## Reading results

```go
if report.TLS.Authenticated() {
	leaf := report.TLS.Certificates[0]
	fmt.Println("expires", leaf.NotAfter)
}
if size, ok := report.Extensions.Size(); ok {
	fmt.Println("max message size", size)
}
fmt.Println(report.ExtensionsAfterTLS.AuthMechanisms())
fmt.Println(report.Supports("SMTPUTF8"))
if s := report.Stage(smtpcheck.StageTLS); s != nil {
	fmt.Println("handshake took", s.Duration)
}
```

`TLS.Trusted`, `Extensions.Has`, `Size`, `AuthMechanisms` and `Supports` are
safe on nil receivers and return false or nil. Check the pointer itself when
you need to tell "unknown" from "absent".

## Findings

```go
for _, f := range report.Findings {
	switch f.Code {
	case smtpcheck.FindingCertificateExpired, smtpcheck.FindingCertificateHostnameMismatch:
		alert(f.Message, f.Code.DocURL())
	}
}
```

`smtpcheck.FindingCodes()` lists every code the version can report, and
`Explain()` on a `FindingCode` or `FailureKind` returns what it means and what
to check, the same text as its documentation page.

## JSON

`json.Marshal(report)` produces the same object as `smtpcheck --json`,
documented in the [JSON report reference](../../reference/json-report).
